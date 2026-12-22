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
		if slices.Equal(hello.SupportedProtos, []string{checkProtocol}) {
			return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{id.Certificate}, NextProtos: []string{checkProtocol}}, nil
		}
		return nil, nil
	}
	secure := tls.Server(c, cfg)
	c.SetDeadline(time.Now().Add(5 * time.Second))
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
	fp, err := loomwire.PeerSPKIFromTLS(state)
	if err != nil || state.NegotiatedProtocol != linkProtocol {
		secure.Close()
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.listener == ln && h.ready() && h.dir.Published {
		for _, peer := range h.dir.Accept {
			if h.dir.Peers[peer].FP == fp {
				h.attach(secure, h.dir.Peers[peer], false)
				return
			}
		}
	}
	secure.Close()
}

func (h *handler) dial(p device, id *loomwire.Identity) {
	defer func() { h.mu.Lock(); delete(h.dialing, p.ID); h.mu.Unlock() }()
	ctx, cancel := context.WithTimeout(h.ctx, 5*time.Second)
	defer cancel()
	dialer := tls.Dialer{Config: id.ClientTLSConfig(p.FP, linkProtocol)}
	conn, err := dialer.DialContext(ctx, "tcp", p.Address)
	if err != nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.ready() || h.dir.Peers[p.ID] != p || h.identity.SPKIFingerprint != id.SPKIFingerprint {
		conn.Close()
		return
	}
	h.attach(conn, p, true)
}

func (h *handler) ready() bool {
	return !h.offline && time.Now().UnixMilli() < h.dir.Deadline && h.ctx.Err() == nil
}

func (h *handler) attach(conn net.Conn, p device, outbound bool) {
	if old := h.links[p.ID]; old != nil && !old.session.IsClosed() {
		conn.Close()
		return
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
		return
	}
	l := &link{session: session, fp: p.FP, address: p.Address, outbound: outbound, started: time.Now().UnixMilli()}
	h.links[p.ID] = l
	go h.receive(p.ID, l)
	go l.measure()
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
