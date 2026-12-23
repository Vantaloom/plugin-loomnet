package egress_test

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"

	"vantaloom.dev/plugins/loomnet/egress"
	"vantaloom.dev/plugins/loomnet/egress/egresstest"
	"vantaloom.dev/plugins/loomnet/reason"
)

func greeter(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, "hello\n")
			_ = c.Close()
		}
	}()
	return ln.Addr().String()
}

func TestDialUsesTheProxyAndNothingElse(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1") // 宿主机的设置不算数
	proxy := egresstest.Start(t, map[string]string{"only.proxy.knows:443": greeter(t)})
	conn, err := egress.Dial(t.Context(), proxy.Via(), "only.proxy.knows:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if line, _ := bufio.NewReader(conn).ReadString('\n'); line != "hello\n" || proxy.Tunnels.Load() != 1 {
		t.Fatalf("%q through %d tunnels", line, proxy.Tunnels.Load())
	}

	direct, err := egress.Dial(t.Context(), func(*http.Request) (*url.URL, error) { return nil, nil }, greeter(t))
	if err != nil {
		t.Fatal(err)
	}
	direct.Close()
}

func TestRefusalsSayWhoRefused(t *testing.T) {
	proxy := egresstest.Start(t, nil)
	for _, c := range []struct {
		status int
		body   string
		want   reason.Code
	}{
		{407, "", reason.ProxyAuth},
		{403, "blocked", reason.ProxyRefused},
		// 本机的代理插件转述上游代理的回答
		{502, "HTTP 代理拒绝连接：407 Proxy Authentication Required", reason.ProxyAuth},
		{502, "HTTP 代理拒绝连接：403 Forbidden", reason.ProxyRefused},
		{502, "SOCKS5 用户名或密码不对", reason.ProxyAuth},
		{502, "SOCKS5 代理拒绝连接（0x02）", reason.ProxyRefused},
		{502, "dial tcp 192.0.2.1:1080: connect: connection refused", reason.ProxyUnavailable},
	} {
		proxy.Set(c.status, c.body)
		if _, err := egress.Dial(t.Context(), proxy.Via(), "x.test:443"); reason.Of(err) != c.want {
			t.Errorf("%d %q: %v, want %s", c.status, c.body, err, c.want)
		}
	}
	// 代理没有问题，是它也连不到对方。
	for _, body := range []string{"", "HTTP 代理拒绝连接：504 Gateway Timeout", "SOCKS5 代理拒绝连接（0x05）"} {
		proxy.Set(502, body)
		if _, err := egress.Dial(t.Context(), proxy.Via(), "x.test:443"); !errors.Is(err, egress.ErrTarget) {
			t.Errorf("%q: %v", body, err)
		}
	}
}

func TestABrokenProxyIsNotReplacedByADirectConnection(t *testing.T) {
	target := greeter(t)
	for name, proxy := range map[string]egress.Proxy{
		"解析失败": func(*http.Request) (*url.URL, error) { return nil, errors.New("代理用不了：已停用") },
		"连不上":  func(*http.Request) (*url.URL, error) { return url.Parse("http://127.0.0.1:1") },
	} {
		if conn, err := egress.Dial(t.Context(), proxy, target); reason.Of(err) != reason.ProxyUnavailable {
			t.Errorf("%s: %v %v", name, conn, err)
		}
	}
}
