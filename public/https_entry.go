package public

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/websocket"
	"vantaloom.dev/plugins/loomnet/egress"
	"vantaloom.dev/plugins/loomnet/reason"
	"vantaloom.dev/sdk/go/loomwire"
)

// 入口对外就是一个普通的 HTTPS 网站：TLS（http/1.1）上的 WebSocket，里面再走一层核对双方密钥的 TLS。
// 只放行网页的网络和 HTTP 代理因此也能过。外层证书不用来认人，被公司网关换掉也不影响里层。
const (
	webProtocol  = "http/1.1"
	entryPath    = "/loomnet"
	entryTimeout = 12 * time.Second
)

func webServerConfig(id *loomwire.Identity) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{id.Certificate}, NextProtos: []string{webProtocol}}
}

// serveWeb 处理一条网页连接，直到它接成设备连接或者结束。
func (h *handler) serveWeb(ln net.Listener, id *loomwire.Identity, conn net.Conn) {
	settled := make(chan struct{})
	done := sync.OnceFunc(func() { close(settled) })
	site := http.NewServeMux()
	site.Handle(entryPath, websocket.Server{Handler: func(ws *websocket.Conn) {
		defer done()
		ws.PayloadType = websocket.BinaryFrame
		_ = ws.SetDeadline(time.Now().Add(entryTimeout))
		secure := tls.Server(ws, id.ServerTLSConfig(linkProtocol))
		if err := secure.HandshakeContext(h.ctx); err != nil {
			return
		}
		l := h.admit(ln, secure)
		done()
		if l != nil {
			<-l.session.CloseChan() // 返回就会关掉 WebSocket
		}
	}})
	srv := &http.Server{
		Handler: site, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 16 << 10,
		ErrorLog: log.New(io.Discard, "", 0),
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed {
				done()
			}
		},
	}
	_ = srv.Serve(&singleConn{conn: conn})
	select {
	case <-settled:
	case <-h.ctx.Done():
		_ = conn.Close()
	}
}

// singleConn 是只交出一条连接的监听。
type singleConn struct {
	mu   sync.Mutex
	conn net.Conn
}

func (s *singleConn) Accept() (net.Conn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return nil, net.ErrClosed
	}
	c := s.conn
	s.conn = nil
	return c, nil
}
func (s *singleConn) Close() error   { return nil }
func (s *singleConn) Addr() net.Addr { return &net.TCPAddr{} }

// connect 连到对方的入口。对方是旧版本、没有网页入口时，改用它认识的方式再连一次。
func (h *handler) connect(ctx context.Context, p device, id *loomwire.Identity) (net.Conn, error) {
	conn, err := h.connectWeb(ctx, p, id)
	if err == nil || !noCommonProtocol(err) {
		return conn, err
	}
	raw, err := h.dialEntry(ctx, p)
	if err != nil {
		return nil, err
	}
	return secureTo(ctx, raw, p, id)
}

func noCommonProtocol(err error) bool {
	var alert tls.AlertError
	if errors.As(err, &alert) {
		return alert == 120
	}
	return strings.Contains(err.Error(), "no application protocol") // 对方发来的警报没有导出的类型
}

func (h *handler) dialEntry(ctx context.Context, p device) (net.Conn, error) {
	conn, err := egress.Dial(ctx, h.proxy, p.Address)
	if err != nil {
		return nil, reason.Or(reason.PublicPortClosed, err)
	}
	return conn, nil
}

func (h *handler) connectWeb(ctx context.Context, p device, id *loomwire.Identity) (net.Conn, error) {
	raw, err := h.dialEntry(ctx, p)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(deadline)
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{webProtocol}, InsecureSkipVerify: true}
	if host, _, err := net.SplitHostPort(p.Address); err == nil && net.ParseIP(host) == nil {
		cfg.ServerName = host
	}
	web := tls.Client(raw, cfg)
	if err := web.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, reason.Wrap(reason.EntryBlocked, err)
	}
	where, err := websocket.NewConfig("wss://"+p.Address+entryPath, "https://"+p.Address)
	if err != nil {
		_ = web.Close()
		return nil, err
	}
	ws, err := websocket.NewClient(where, web)
	if err != nil {
		_ = web.Close()
		return nil, reason.Wrap(reason.EntryBlocked, err)
	}
	ws.PayloadType = websocket.BinaryFrame
	return secureTo(ctx, ws, p, id)
}

// secureTo 核对对方的密钥，对方也核对本机的。
func secureTo(ctx context.Context, conn net.Conn, p device, id *loomwire.Identity) (net.Conn, error) {
	cfg := id.ClientTLSConfig(p.FP, linkProtocol)
	verify := cfg.VerifyPeerCertificate
	cfg.VerifyPeerCertificate = func(raw [][]byte, chains [][]*x509.Certificate) error {
		if err := verify(raw, chains); err != nil {
			return reason.Wrap(reason.KeyMismatch, err)
		}
		return nil
	}
	secure := tls.Client(conn, cfg)
	if err := secure.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, reason.Or(reason.EntryBlocked, err)
	}
	return secure, nil
}
