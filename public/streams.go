package public

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"github.com/hashicorp/yamux"
	"io"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"vantaloom.dev/plugins/loomnet/delivery"
	"vantaloom.dev/plugins/loomnet/reason"
	common "vantaloom.dev/proto/gen/vantaloom/common/v1"
	"vantaloom.dev/sdk/go/loomwire"
)

type flow struct {
	grant       pathGrant
	relay       bool
	stop        context.CancelFunc
	ctx         context.Context
	bytes, rate atomic.Int64
}

func (h *handler) validGrant(g pathGrant) bool {
	for _, v := range h.dir.Routes {
		if v.Ticket == g.Ticket && v.From == g.From && v.To == g.To && v.Via == g.Via {
			return true
		}
	}
	return false
}

func (h *handler) track(g pathGrant, relay bool) *flow {
	key := rand.Text()
	ctx, cancel := context.WithCancel(h.ctx)
	f := &flow{grant: g, relay: relay, stop: cancel, ctx: ctx}
	h.streams[key] = f
	go func() {
		defer func() { h.mu.Lock(); delete(h.streams, key); h.mu.Unlock() }()
		t := time.NewTicker(time.Second)
		defer t.Stop()
		var prev int64
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				size := f.bytes.Load()
				f.rate.Store(size - prev)
				prev = size
			}
		}
	}()
	return f
}

func closeOnCancel(ctx context.Context, c net.Conn) {
	context.AfterFunc(ctx, func() { c.SetDeadline(time.Now()); c.Close() })
}

func (h *handler) incoming(peer string, l *link, st *yamux.Stream) {
	defer st.Close()
	defer func() { <-h.slots }()
	st.SetDeadline(time.Now().Add(7 * time.Second))
	var key [64]byte
	if _, err := io.ReadFull(st, key[:]); err != nil {
		return
	}
	h.mu.Lock()
	if h.links[peer] != l || !h.ready() {
		h.mu.Unlock()
		return
	}
	var g pathGrant
	for _, r := range h.dir.Routes {
		if r.Ticket == string(key[:]) {
			g = r
			break
		}
	}
	self := h.dir.Self
	if g.From == "" || g.From == g.To || g.Via == g.From || g.Via == g.To {
		h.mu.Unlock()
		return
	}
	if g.Via == self {
		next := h.links[g.To]
		c := h.cfg
		active := 0
		for _, f := range h.streams {
			if f.relay {
				active++
			}
		}
		if peer != g.From || next == nil || !h.dir.Published || !c.Relay || active >= int(c.Limit) || !slices.Contains(h.dir.Accept, g.From) || !slices.Contains(h.dir.Accept, g.To) {
			h.mu.Unlock()
			return
		}
		f := h.track(g, true)
		h.mu.Unlock()
		defer f.stop()
		closeOnCancel(f.ctx, st)
		out, err := next.session.OpenStream()
		if err != nil {
			return
		}
		defer out.Close()
		closeOnCancel(f.ctx, out)
		if _, err = out.Write(key[:]); err != nil {
			return
		}
		st.SetDeadline(time.Time{})
		h.splice(f, l, next, st, out, int64(c.Mbps)*125000)
		return
	}
	prev := g.From
	if g.Via != "" {
		prev = g.Via
	}
	fp := h.dir.Peers[g.From].FP
	p := h.trusted[fp]
	if self != g.To || peer != prev || p == nil || p.Isolated || !p.AllowInbound {
		h.mu.Unlock()
		return
	}
	id := h.identity
	f := h.track(g, false)
	h.mu.Unlock()
	defer f.stop()
	closeOnCancel(f.ctx, st)
	conn := tls.Server(st, id.ServerTLSConfig(rpcProtocol))
	if conn.HandshakeContext(f.ctx) != nil {
		return
	}
	actual, err := loomwire.PeerSPKIFromTLS(conn.ConnectionState())
	if err != nil || actual != fp {
		return
	}
	var kind [1]byte
	if _, err = io.ReadFull(conn, kind[:]); err != nil || kind[0] != loomwire.StreamKindRPC {
		return
	}
	st.SetDeadline(time.Time{})
	stream := &rpcStream{Conn: conn, f: f, link: l}
	// TLS CloseWrite ends just the request, even for an idle subscription.
	// Keep reading Yamux after that EOF to notice a client closing the response.
	request, writer := io.Pipe()
	defer request.Close()
	go func() {
		_, err := io.Copy(writer, stream)
		writer.CloseWithError(err)
		if err == nil {
			var extra [1]byte
			_, _ = st.Read(extra[:])
		}
		f.stop()
	}()
	inbound := &inboundRPC{rpcStream: stream, request: request}
	loomwire.ServeInboundRPC(h.traffic.WrapStream(p.Id, inbound), loomwire.InboundRPCConfig{
		RootCtx: f.ctx, LocalHTTP: h.local, Pacer: h.pacer, KernelURL: h.env.KernelURL, InternalToken: h.env.InternalToken, CallerPluginID: pluginID, PeerID: p.Id, AllowedScopes: p.AllowedScopes})
}

type inboundRPC struct {
	*rpcStream
	request *io.PipeReader
}

func (s *inboundRPC) Read(p []byte) (int, error) { return s.request.Read(p) }

func (h *handler) pace(ctx context.Context, n, perSec int64) bool {
	h.throttle.Lock()
	if h.next.Before(time.Now()) {
		h.next = time.Now()
	}
	h.next = h.next.Add(time.Second * time.Duration(n) / time.Duration(perSec))
	delay := time.Until(h.next)
	h.throttle.Unlock()
	select {
	case <-time.After(delay):
		return true
	case <-ctx.Done():
		return false
	}
}

func (h *handler) splice(f *flow, a, b *link, left, right net.Conn, perSec int64) {
	var wg sync.WaitGroup
	copySide := func(dst, src net.Conn) {
		defer wg.Done()
		defer dst.Close()
		buf := make([]byte, 16384)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				if !h.pace(f.ctx, int64(n), perSec) {
					return
				}
				written, e := dst.Write(buf[:n])
				size := int64(written)
				a.bytes.Add(size)
				b.bytes.Add(size)
				f.bytes.Add(size)
				h.total.Add(size)
				if e != nil {
					f.stop()
					return
				}
			}
			if err != nil {
				if !errors.Is(err, io.EOF) {
					f.stop()
				}
				return
			}
		}
	}
	wg.Add(2)
	go copySide(left, right)
	copySide(right, left)
	wg.Wait()
}

// loomwire closes only the request half before reading the response.
type rpcStream struct {
	*tls.Conn
	f        *flow
	link     *link
	outbound bool
}

func (s *rpcStream) Close() error { return s.CloseWrite() }
func (s *rpcStream) CancelReadSide() {
	if s.outbound {
		s.f.stop()
	}
}
func (s *rpcStream) Read(p []byte) (int, error) {
	n, e := s.Conn.Read(p)
	s.link.bytes.Add(int64(n))
	if e != nil && s.outbound {
		s.f.stop()
	}
	return n, e
}
func (s *rpcStream) Write(p []byte) (int, error) {
	n, e := s.Conn.Write(p)
	s.link.bytes.Add(int64(n))
	return n, e
}

func (h *handler) open(ctx context.Context, g pathGrant) (*rpcStream, error) {
	h.mu.Lock()
	first := g.To
	if g.Via != "" {
		first = g.Via
	}
	l := h.links[first]
	p := h.dir.Peers[g.To]
	trust := h.trusted[p.FP]
	if l == nil || !h.ready() || !h.validGrant(g) || g.From != h.dir.Self || trust == nil || !trust.AllowOutbound || trust.Isolated || len(p.FP) != 64 {
		h.mu.Unlock()
		return nil, errors.New("公网路由未授权或已下线")
	}
	f := h.track(g, false)
	id := h.identity
	h.mu.Unlock()
	stop := context.AfterFunc(ctx, f.stop)
	context.AfterFunc(f.ctx, func() { stop() })
	st, err := l.session.OpenStream()
	if err != nil {
		f.stop()
		return nil, err
	}
	closeOnCancel(f.ctx, st)
	st.SetDeadline(time.Now().Add(7 * time.Second))
	if _, err = io.WriteString(st, g.Ticket); err != nil {
		f.stop()
		return nil, err
	}
	c := tls.Client(st, id.ClientTLSConfig(p.FP, rpcProtocol))
	if err = c.HandshakeContext(f.ctx); err != nil {
		f.stop()
		return nil, err
	}
	st.SetDeadline(time.Time{})
	h.mu.Lock()
	if h.validGrant(g) {
		h.handshakes[g.Ticket] = time.Now().UnixMilli()
	}
	h.mu.Unlock()
	return &rpcStream{Conn: c, f: f, link: l, outbound: true}, nil
}

func (h *handler) send(ctx context.Context, peer string, qos common.QosTier, req *http.Request) (*http.Response, error) {
	h.mu.Lock()
	choices := h.choices(peer)
	h.mu.Unlock()
	var last error
	for _, route := range choices {
		stream, err := h.open(ctx, route)
		if err != nil {
			code := reason.PublicPortClosed
			if route.Via != "" {
				code = reason.RelayHandshake
			}
			last = delivery.NotSent(reason.Or(code, err))
			continue
		}
		resp, err := loomwire.RoundTripOverStream(ctx, h.traffic.WrapStream(peer, stream), h.pacer, qos, req)
		if err != nil {
			stream.f.stop()
			return nil, fmt.Errorf("公网传输中断，执行结果未知，请核对后再试: %w", err)
		}
		return resp, nil
	}
	if last != nil {
		return nil, last
	}
	return nil, delivery.NotSent(errors.New("公网路径不可用"))
}
