// Package egresstest 是测试用的 HTTP 代理。它自己认得几个假域名，用这些域名就能证明连接确实走了代理。
package egresstest

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"

	"vantaloom.dev/plugins/loomnet/egress"
)

type Proxy struct {
	Hosts   map[string]string // 假域名:端口 → 真实地址
	Tunnels atomic.Int32
	server  *httptest.Server
	mu      sync.Mutex
	open    []net.Conn
	refuse  int
	body    string
}

func Start(t *testing.T, hosts map[string]string) *Proxy {
	p := &Proxy{Hosts: hosts}
	p.server = httptest.NewServer(p)
	t.Cleanup(func() { p.Cut(); p.server.Close() })
	return p
}

// Via 让拨号走这个代理。
func (p *Proxy) Via() egress.Proxy {
	return func(*http.Request) (*url.URL, error) { return url.Parse(p.server.URL) }
}

// Set 让代理一律用 refuse 这个状态码拒绝，body 是正文。refuse 为 0 时恢复正常。
func (p *Proxy) Set(refuse int, body string) {
	p.mu.Lock()
	p.refuse, p.body = refuse, body
	p.mu.Unlock()
}

// Cut 切断所有正在用的隧道。
func (p *Proxy) Cut() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.open {
		_ = c.Close()
	}
	p.open = nil
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		http.Error(w, "只支持 CONNECT", http.StatusMethodNotAllowed)
		return
	}
	p.mu.Lock()
	refuse, body := p.refuse, p.body
	p.mu.Unlock()
	if refuse != 0 {
		w.WriteHeader(refuse)
		_, _ = io.WriteString(w, body)
		return
	}
	to, err := net.Dial("tcp", p.Hosts[r.Host])
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	from, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		_ = to.Close()
		return
	}
	p.Tunnels.Add(1)
	p.mu.Lock()
	p.open = append(p.open, from, to)
	p.mu.Unlock()
	_, _ = io.WriteString(from, "HTTP/1.1 200 Connection Established\r\n\r\n")
	go func() { _, _ = io.Copy(to, buffered); _ = to.Close() }()
	_, _ = io.Copy(from, to)
	_ = from.Close()
}
