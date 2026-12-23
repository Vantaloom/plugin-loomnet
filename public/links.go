package public

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"github.com/hashicorp/yamux"
	"io"
	"net"
	"slices"
	"sync/atomic"
	"time"
	"vantaloom.dev/plugins/loomnet/reason"
	"vantaloom.dev/sdk/go/loomwire"
)

const (
	checkProtocol = "loomnet-public-check/1"
	linkProtocol  = "loomnet-public/1"
	rpcProtocol   = "loomnet-public-rpc/1"
)

type link struct {
	session          *yamux.Session
	fp, address      string
	outbound         bool
	started          int64
	rtt, rate, bytes atomic.Int64
}

func (h *handler) accept(ln net.Listener) {
	window := time.Now()
	count := 0
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		if time.Since(window) >= time.Second {
			window = time.Now()
			count = 0
		}
		count++
		if count > 32 {
			c.Close()
			continue
		}
		select {
		case h.handshakesInFlight <- struct{}{}:
			go func() { defer func() { <-h.handshakesInFlight }(); h.handshake(ln, c) }()
		default:
			c.Close()
		}
	}
}

func (h *handler) handshake(ln net.Listener, c net.Conn) {
	h.mu.Lock()
	id := h.identity
	h.mu.Unlock()
	cfg := id.ServerTLSConfig(linkProtocol)
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		switch {
		case slices.Equal(hello.SupportedProtos, []string{checkProtocol}):
			return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{id.Certificate}, NextProtos: []string{checkProtocol}}, nil
		case slices.Contains(hello.SupportedProtos, linkProtocol): // 旧版本直接连，不经网页那一层
			return nil, nil
		}
		return webServerConfig(id), nil
	}
	secure := tls.Server(c, cfg)
	c.SetDeadline(time.Now().Add(entryTimeout))
	if err := secure.HandshakeContext(h.ctx); err != nil {
		c.Close()
		return
	}
	state := secure.ConnectionState()
	if state.NegotiatedProtocol == checkProtocol {
		defer secure.Close()
		var nonce [32]byte
		if _, err := io.ReadFull(secure, nonce[:]); err == nil {
			proof := sha256.Sum256(nonce[:])
			secure.Write(proof[:])
		}
		return
	}
	if state.NegotiatedProtocol != linkProtocol {
		c.SetDeadline(time.Time{})
		h.serveWeb(ln, id, secure)
		return
	}
	h.admit(ln, secure)
}

// admit 只收 Hub 目录里允许连进来的设备，按密钥认。
func (h *handler) admit(ln net.Listener, secure *tls.Conn) *link {
	fp, err := loomwire.PeerSPKIFromTLS(secure.ConnectionState())
	if err != nil {
		secure.Close()
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.listener == ln && h.ready() && h.dir.Published {
		for _, peer := range h.dir.Accept {
			if h.dir.Peers[peer].FP == fp {
				return h.attach(secure, h.dir.Peers[peer], false)
			}
		}
	}
	secure.Close()
	return nil
}

func (h *handler) dial(p device, id *loomwire.Identity) {
	defer func() { h.mu.Lock(); delete(h.dialing, p.ID); h.mu.Unlock() }()
	ctx, cancel := context.WithTimeout(h.ctx, entryTimeout)
	defer cancel()
	conn, err := h.connect(ctx, p, id)
	h.mu.Lock()
	defer h.mu.Unlock()
	if err != nil {
		h.failed(p, err)
		return
	}
	if !h.ready() || h.dir.Peers[p.ID] != p || h.identity.SPKIFingerprint != id.SPKIFingerprint {
		conn.Close()
		return
	}
	h.attach(conn, p, true)
}

func (h *handler) ready() bool {
	return !h.offline && time.Now().UnixMilli() < h.dir.Deadline && h.ctx.Err() == nil
}

// dialFailure 记住上一次连不上的原因，并把重试间隔逐渐拉长到半分钟。
type dialFailure struct {
	address string
	err     error
	wait    time.Duration
	next    time.Time
}

func (h *handler) failed(p device, err error) {
	f := h.failures[p.ID]
	if f.address != p.Address {
		f = dialFailure{address: p.Address}
	}
	f.err = err
	f.wait = min(30*time.Second, max(2*time.Second, 2*f.wait))
	f.next = time.Now().Add(f.wait)
	h.failures[p.ID] = f
}

func (h *handler) resting(p device) bool {
	f := h.failures[p.ID]
	return f.address == p.Address && time.Now().Before(f.next)
}

func (h *handler) attach(conn net.Conn, p device, outbound bool) *link {
	if old := h.links[p.ID]; old != nil && !old.session.IsClosed() {
		conn.Close()
		return nil
	}
	conn.SetDeadline(time.Time{})
	cfg := yamux.DefaultConfig()
	cfg.LogOutput = io.Discard
	cfg.KeepAliveInterval = 5 * time.Second
	cfg.ConnectionWriteTimeout = 5 * time.Second
	cfg.StreamOpenTimeout = 6 * time.Second
	cfg.StreamCloseTimeout = 10 * time.Second
	start := yamux.Server
	if outbound {
		start = yamux.Client
	}
	session, err := start(conn, cfg)
	if err != nil {
		conn.Close()
		return nil
	}
	l := &link{session: session, fp: p.FP, address: p.Address, outbound: outbound, started: time.Now().UnixMilli()}
	h.links[p.ID] = l
	delete(h.yielded, p.ID)
	go h.receive(p.ID, l)
	go l.measure()
	return l
}

func (l *link) measure() {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var prev int64
	for {
		delay, err := l.session.Ping()
		if err != nil {
			l.session.Close()
			return
		}
		l.rtt.Store(max(1, delay.Milliseconds()))
		select {
		case <-l.session.CloseChan():
			return
		case <-tick.C:
			total := l.bytes.Load()
			l.rate.Store(total - prev)
			prev = total
		}
	}
}

func (h *handler) receive(peer string, l *link) {
	defer func() {
		h.mu.Lock()
		if h.links[peer] == l {
			delete(h.links, peer)
			// 对方不接受这台设备时，先完成握手再断开，所以刚接通就断也算没连上。
			if l.outbound && time.Since(time.UnixMilli(l.started)) < 3*time.Second && h.ctx.Err() == nil {
				h.failed(h.dir.Peers[peer], reason.New(reason.EntryBlocked, "刚接通就被断开"))
			} else {
				delete(h.failures, peer)
			}
		}
		h.mu.Unlock()
		l.session.Close()
	}()
	for {
		st, err := l.session.AcceptStream()
		if err != nil {
			return
		}
		select {
		case h.slots <- struct{}{}:
			go h.incoming(peer, l, st)
		default:
			st.Close()
		}
	}
}
