package service

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/url"
	"time"

	"golang.org/x/net/websocket"

	"vantaloom.dev/plugins/loomnet/egress"
	"vantaloom.dev/plugins/loomnet/reason"
	accountv1 "vantaloom.dev/proto/gen/vantaloom/plugins/account/v1"
	"vantaloom.dev/sdk/go/hubroute"
)

// Hub 每 30 秒问一次在不在。超过这么久什么都没收到，就是连接已经断了而两端都没有发现。
const hubSilence = 75 * time.Second

// dialHubSignal 按用户的代理连 Hub 的信令。直连端口也一样：设了代理就都走代理。
func (h *Handler) dialHubSignal(ctx context.Context, credentials *accountv1.ResolveInternalHubTokenResponse, endpoint string, direct bool, hubID string) (*websocket.Conn, error) {
	where, err := buildHubSignalWSURL(endpoint, hubID)
	if err != nil {
		return nil, err
	}
	cfg, err := websocket.NewConfig(where, endpoint)
	if err != nil {
		return nil, err
	}
	cfg.Header.Set("Authorization", "Bearer "+credentials.BearerToken)
	raw, err := egress.Dial(ctx, h.proxy, hostPort(cfg.Location))
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	var conn net.Conn = &watchedConn{Conn: raw}
	if cfg.Location.Scheme == "wss" {
		secure := &tls.Config{ServerName: cfg.Location.Hostname()}
		if direct {
			secure = hubroute.TLS(credentials.DirectSpki)
		}
		web := tls.Client(conn, secure)
		if err := web.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		conn = web
	}
	ws, err := websocket.NewClient(cfg, conn)
	if err != nil {
		_ = raw.Close()
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return nil, err
	}
	return ws, nil
}

func hostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "443"
		if u.Scheme == "ws" {
			port = "80"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// 一帧这么久还写不出去，就当连接断了。
const hubWriteLimit = 8 * time.Second

// watchedConn 太久没有收到任何数据、或者写不出去就报错，好让信令重连。回答 Hub 的询问不经过
// sendHubSignal，所以每次写都重新计时。
type watchedConn struct{ net.Conn }

func (c *watchedConn) Write(p []byte) (int, error) {
	if err := c.SetWriteDeadline(time.Now().Add(hubWriteLimit)); err != nil {
		return 0, err
	}
	return c.Conn.Write(p)
}

func (c *watchedConn) Read(p []byte) (int, error) {
	if err := c.SetReadDeadline(time.Now().Add(hubSilence)); err != nil {
		return 0, err
	}
	return c.Conn.Read(p)
}

// hubState 更新和 Hub 的连接情况。err 为空表示信令已经连上。
func (h *Handler) hubState(signedIn bool, endpoint string, err error) {
	h.hubMu.Lock()
	changed := h.hubLoggedIn != signedIn || h.hubConnected != (signedIn && err == nil) || codeOf(h.hubLastError) != reason.Of(err)
	h.hubLoggedIn, h.hubConnected, h.hubEndpoint = signedIn, signedIn && err == nil, endpoint
	h.hubLastError = ""
	if err != nil {
		h.hubLastError = err.Error()
		h.lastCheckedMs = time.Now().UnixMilli()
	}
	h.hubMu.Unlock()
	if changed {
		h.publishFleetTopic()
	}
}

func codeOf(problem string) reason.Code {
	if why := reason.Parse(problem); why != nil {
		return why.Code
	}
	return ""
}

var errSignedOut = reason.New(reason.SignedOut, "")

// hubProblem 是现在用不了 Hub 的原因。能用、或者刚启动还不知道时为空。
func (h *Handler) hubProblem() string {
	h.hubMu.RLock()
	defer h.hubMu.RUnlock()
	switch {
	case h.hubConnected:
		return ""
	case reason.Of(h.hubSyncError) == reason.SignedOut:
		return errSignedOut.Error() // 登录过期时信令只说握手失败，同步那边说得清楚
	}
	return h.hubLastError
}

var errHubNotConnected = errors.New("和 Hub 的信令没有连上")

// sendHubSignal 经 Hub 把一帧交给同账号的另一台电脑。
func (h *Handler) sendHubSignal(frame hubSignalFrame) error {
	h.hubMu.RLock()
	ws := h.hubWS
	h.hubMu.RUnlock()
	if ws == nil {
		return errHubNotConnected
	}
	return websocket.JSON.Send(ws, frame)
}
