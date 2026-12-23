// Package egress 按用户设置的代理往外拨 TCP。设了代理就只走代理，代理用不了就报错，不改成直连；
// 没设代理就直连，不看本机的 HTTP_PROXY。
package egress

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"vantaloom.dev/plugins/loomnet/reason"
	"vantaloom.dev/sdk/go/outbound"
	"vantaloom.dev/sdk/go/plugin"
)

// Proxy 返回这次连接要走的代理，nil 表示直连。
type Proxy func(*http.Request) (*url.URL, error)

// Default 是用户在「网络与代理」里选的默认代理。
func Default(env plugin.RuntimeEnv) Proxy {
	return Proxy(outbound.Proxy(outbound.Proxies(env), outbound.Default))
}

// Dial 连到 addr。经代理时用 CONNECT，和浏览器打开 HTTPS 网页的走法一样。
func Dial(ctx context.Context, proxy Proxy, addr string) (net.Conn, error) {
	dialer := net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second}
	if proxy == nil {
		return dialer.DialContext(ctx, "tcp", addr)
	}
	via, err := proxy((&http.Request{URL: &url.URL{Scheme: "https", Host: addr}, Host: addr}).WithContext(ctx))
	if err != nil {
		return nil, reason.Wrap(reason.ProxyUnavailable, err)
	}
	if via == nil {
		return dialer.DialContext(ctx, "tcp", addr)
	}
	conn, err := dialer.DialContext(ctx, "tcp", via.Host)
	if err != nil {
		return nil, reason.Wrap(reason.ProxyUnavailable, err)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	tunnel, err := connect(conn, via, addr)
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return tunnel, nil
}

func connect(conn net.Conn, via *url.URL, addr string) (net.Conn, error) {
	head := "CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\nProxy-Connection: Keep-Alive\r\n"
	if via.User != nil {
		password, _ := via.User.Password()
		head += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(via.User.Username()+":"+password)) + "\r\n"
	}
	if _, err := io.WriteString(conn, head+"\r\n"); err != nil {
		return nil, reason.Wrap(reason.ProxyUnavailable, err)
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, reason.Wrap(reason.ProxyUnavailable, err)
	}
	if resp.StatusCode == http.StatusOK {
		if reader.Buffered() == 0 {
			return conn, nil
		}
		return &buffered{Conn: conn, reader: reader}, nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	return nil, refused(resp.StatusCode, strings.TrimSpace(string(body)))
}

// ErrTarget 是代理工作正常、但它也连不到对方。
var ErrTarget = errors.New("代理连不到对方")

// 本机的代理插件把上游代理的拒绝统一回成 502，真正的原因只写在正文里。
var (
	upstreamStatus = regexp.MustCompile(`代理拒绝连接：(\d{3})`)
	upstreamSocks  = regexp.MustCompile(`SOCKS5 代理拒绝连接（0x([0-9a-f]{2})）`)
	upstreamLogin  = regexp.MustCompile(`SOCKS5 (用户名或密码不对|代理不接受这种登录方式)`)
)

func refused(status int, body string) error {
	if status == http.StatusBadGateway && body != "" {
		if upstreamLogin.MatchString(body) {
			return reason.New(reason.ProxyAuth, body)
		}
		if m := upstreamSocks.FindStringSubmatch(body); m != nil {
			if m[1] == "02" { // 规则不允许
				return reason.New(reason.ProxyRefused, body)
			}
			return fmt.Errorf("%w（SOCKS5 0x%s）", ErrTarget, m[1])
		}
		m := upstreamStatus.FindStringSubmatch(body)
		if m == nil {
			return reason.New(reason.ProxyUnavailable, body)
		}
		status, _ = strconv.Atoi(m[1])
	}
	detail := fmt.Sprintf("HTTP %d", status)
	switch {
	case status == http.StatusProxyAuthRequired:
		return reason.New(reason.ProxyAuth, detail)
	case status >= 400 && status < 500:
		return reason.New(reason.ProxyRefused, detail)
	}
	return fmt.Errorf("%w（%s）", ErrTarget, detail)
}

type buffered struct {
	net.Conn
	reader *bufio.Reader
}

func (c *buffered) Read(p []byte) (int, error) { return c.reader.Read(p) }
