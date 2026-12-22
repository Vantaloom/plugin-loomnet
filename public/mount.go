package public

import (
	"bytes"
	"connectrpc.com/connect"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"google.golang.org/protobuf/proto"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	v1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	"vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1/loomnetv1connect"
	api "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_public/v1"
	rpc "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_public/v1/loomnet_publicv1connect"
	"vantaloom.dev/sdk/go/config"
	"vantaloom.dev/sdk/go/loomwire"
	"vantaloom.dev/sdk/go/plugin"
	"vantaloom.dev/sdk/go/transport"
)

const pluginID = "builtin.loomnet-public"

type settings struct {
	Account  string
	Endpoint string
	Config   *api.PublicConfig
}
type handler struct {
	loomnetv1connect.UnimplementedLoomTransportProviderServiceHandler
	rpc.UnimplementedLoomNetPublicServiceHandler
	ctx                context.Context
	env                plugin.RuntimeEnv
	local, coordinator *http.Client
	store              *config.Store[settings]
	op                 sync.Mutex
	mu                 sync.Mutex
	identity           *loomwire.Identity
	cfg                *api.PublicConfig
	dir                directory
	trusted            map[string]*v1.TrustedPeerRecord
	listener           net.Listener
	issue              string
	resume             string
	withdrawPending    bool
	offline            bool
	links              map[string]*link
	dialing            map[string]bool
	streams            map[string]*flow
	handshakes         map[string]int64
	traffic            *loomwire.TrafficTracker
	total              atomic.Int64
	pacer              *loomwire.QosPacer
	throttle           sync.Mutex
	next               time.Time
	slots              chan struct{}
	handshakesInFlight chan struct{}
}

// Mount starts builtin.loomnet-public.
func Mount(env plugin.RuntimeEnv, scope *plugin.Scope, mux *http.ServeMux) error {
	store, err := config.LoadStore(filepath.Join(env.DataDir, "config", "public.json"), settings{Config: defaults()})
	if err != nil {
		return err
	}
	h := newHandler(scope.Context(), env)
	h.store = store
	h.coordinator = env.CapabilityClient("loomnet")
	release := env.StayAwake("loomnet.transport.public")
	scope.OnDispose(func() { defer release(); h.shutdown() })
	mux.Handle(rpc.NewLoomNetPublicServiceHandler(h, transport.DefaultHandlerOptions()...))
	mux.Handle(loomnetv1connect.NewLoomTransportProviderServiceHandler(h, transport.DefaultHandlerOptions()...))
	mux.HandleFunc(loomwire.InternalTransportRoundTripPath, h.roundTrip)
	go h.loop()
	return nil
}

func defaults() *api.PublicConfig {
	return &api.PublicConfig{Port: 48443, PublicPort: 48443, Limit: 16, Mbps: 50}
}
func newHandler(ctx context.Context, env plugin.RuntimeEnv) *handler {
	return &handler{ctx: ctx, env: env, local: transport.NewH2CLoopbackClient(), cfg: defaults(), handshakes: map[string]int64{}, offline: true, links: map[string]*link{}, dialing: map[string]bool{}, streams: map[string]*flow{}, slots: make(chan struct{}, 256), handshakesInFlight: make(chan struct{}, 64), traffic: loomwire.NewTrafficTracker(), pacer: loomwire.NewQosPacer()}
}

func (h *handler) shutdown() {
	h.op.Lock()
	defer h.op.Unlock()
	h.mu.Lock()
	published := h.dir.Published
	h.reset()
	h.mu.Unlock()
	if published && h.coordinator != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		h.fetch(ctx, "withdraw")
	}
}

func (h *handler) reset() {
	if h.listener != nil {
		h.listener.Close()
		h.listener = nil
	}
	for _, l := range h.links {
		go l.session.Close()
	}
	for _, f := range h.streams {
		f.stop()
	}
	h.links = map[string]*link{}
	h.dir = directory{}
	h.handshakes = map[string]int64{}
	h.resume = ""
	h.offline = true
}

func (h *handler) loop() {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	go h.expire()
	for {
		h.op.Lock()
		if h.ctx.Err() != nil {
			h.op.Unlock()
			return
		}
		h.refresh("sync")
		h.op.Unlock()
		select {
		case <-h.ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func (h *handler) expire() {
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-h.ctx.Done():
			return
		case now := <-t.C:
			h.mu.Lock()
			if h.dir.Deadline != 0 && now.UnixMilli() >= h.dir.Deadline {
				h.reset()
				h.issue = "Hub 授权已过期"
			}
			h.mu.Unlock()
		}
	}
}

func (h *handler) fetch(ctx context.Context, action string) (directory, error) {
	h.mu.Lock()
	c := h.cfg
	cmd := publicCommand{Action: action, Published: h.dir.Published, Host: c.Host, Port: int(c.PublicPort), Relay: c.Relay, Allowed: c.Allowed, Limit: int(c.Limit), Mbps: int(c.Mbps)}
	if action == "withdraw" || action == "status" || h.dir.Account == "" {
		cmd.Allowed = nil
		cmd.Relay = false
	}
	for _, f := range h.streams {
		if f.relay {
			cmd.Active++
		}
	}
	for id, l := range h.links {
		cmd.Links = append(cmd.Links, physicalLink{Peer: id, Outbound: l.outbound, Handshake: l.started, RTT: l.rtt.Load(), Rate: l.rate.Load()})
	}
	h.mu.Unlock()
	if action == "status" {
		cmd.Links = nil
	}
	body, err := json.Marshal(cmd)
	if err != nil {
		return directory{}, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", h.env.KernelURL+"/internal/loomnet/v1/public", bytes.NewReader(body))
	if err != nil {
		return directory{}, err
	}
	resp, err := h.coordinator.Do(req)
	if err != nil {
		return directory{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return directory{}, err
	}
	if resp.StatusCode != 200 {
		var msg struct{ Error string }
		_ = json.Unmarshal(raw, &msg)
		// Hub validates membership before returning the updated directory.
		// Re-read it without stale device IDs, then renew on the next tick.
		if action == "sync" && ((resp.StatusCode == 403 && msg.Error == "只允许同账号的其他设备") ||
			(resp.StatusCode == 400 && msg.Error == "链路数据错误")) {
			return h.fetch(ctx, "status")
		}
		if resp.StatusCode == 401 || resp.StatusCode == 403 {
			h.mu.Lock()
			wasActive := h.dir.Account != "" && (h.dir.Published || h.resume != "")
			h.reset()
			h.cfg = defaults()
			if wasActive {
				if err := h.persistEndpoint(""); err != nil {
					h.mu.Unlock()
					return directory{}, err
				}
			}
			h.mu.Unlock()
		}
		if msg.Error != "" {
			return directory{}, errors.New(msg.Error)
		}
		return directory{}, fmt.Errorf("Hub HTTP %d", resp.StatusCode)
	}
	var d directory
	if json.Unmarshal(raw, &d) != nil || d.Self == "" || d.Account == "" || d.Deadline <= time.Now().UnixMilli() {
		return directory{}, errors.New("Hub 公网授权无效")
	}
	return d, nil
}

func (h *handler) refresh(action string) {
	ctx, cancel := context.WithTimeout(h.ctx, 8*time.Second)
	defer cancel()
	err := h.sync(ctx, action)
	h.mu.Lock()
	defer h.mu.Unlock()
	if err != nil {
		h.offline = true
		h.issue = err.Error()
	} else {
		h.issue = ""
	}
}

func (h *handler) sync(ctx context.Context, action string) error {
	cli := loomnetv1connect.NewLoomNetCoordinatorServiceClient(h.coordinator, h.env.KernelURL, transport.DefaultConnectOptions()...)
	res, err := cli.GetLocalTransportIdentity(ctx, connect.NewRequest(&v1.GetLocalTransportIdentityRequest{ProviderId: "public"}))
	if err != nil {
		return err
	}
	id, err := loomwire.IdentityFromSeed(res.Msg.Ed25519Seed, res.Msg.NodeId, res.Msg.CertDer)
	if err != nil {
		return err
	}
	h.mu.Lock()
	if h.identity != nil && id.SPKIFingerprint != h.identity.SPKIFingerprint {
		h.reset()
	}
	h.identity = id
	h.setTrust(res.Msg.TrustedPeers)
	if action == "sync" {
		switch {
		case h.dir.Account == "":
			action = "status"
		case h.withdrawPending:
			action = "withdraw"
		case h.resume != "" && !h.dir.Published && h.listener != nil:
			action = "test"
		}
	}
	resume := h.resume
	h.mu.Unlock()
	d, err := h.fetch(ctx, action)
	if err != nil {
		return err
	}
	if d.Peers[d.Self].FP != id.SPKIFingerprint {
		return errors.New("Hub 设备公钥不匹配")
	}
	if resume != "" && action == "test" {
		if d.Endpoint != resume {
			h.mu.Lock()
			h.resume = ""
			err := h.persistEndpoint("")
			h.mu.Unlock()
			if err != nil {
				return err
			}
			return errors.New("公网入口已变化，请确认后重新发布")
		}
		d, err = h.fetch(ctx, "publish")
		if err != nil {
			return err
		}
		action = "publish"
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if d.Peers[d.Self].FP != id.SPKIFingerprint {
		return errors.New("Hub 设备公钥不匹配")
	}
	if h.dir.Account != d.Account || h.dir.Self != d.Self {
		h.reset()
		saved, _ := h.store.Get()
		h.cfg = defaults()
		if saved.Account == d.Account+"/"+d.Self && saved.Config != nil {
			h.cfg = saved.Config
			h.resume = saved.Endpoint
		}
	}
	if err := h.pruneAllowed(d); err != nil {
		return err
	}
	if action == "withdraw" {
		h.withdrawPending = false
	}
	if action == "publish" && d.Published && !h.withdrawPending {
		if err := h.persistEndpoint(d.Endpoint); err != nil {
			h.withdraw()
			return err
		}
		h.resume = ""
	}
	if action == "status" {
		if h.resume == "" || h.resume != d.Endpoint || !h.cfg.Listen {
			h.withdrawPending = d.Published
			d.Published = false
			d.Accept = nil
		} else if d.Published {
			h.resume = ""
		}
	}
	if h.withdrawPending {
		d.Published = false
		d.Accept = nil
	}
	h.apply(d)
	if h.cfg.Listen {
		if !available(h.cfg) {
			h.withdraw()
			if h.listener != nil {
				h.listener.Close()
				h.listener = nil
			}
			return errors.New("所选网卡地址已离线，监听暂停")
		}
		if h.listener == nil {
			ln, err := net.Listen("tcp", bindAddress(h.cfg))
			if err != nil {
				h.withdraw()
				return err
			}
			h.listener = ln
			go h.accept(ln)
		}
	}
	return nil
}

// The directory removes obsolete links and tickets in apply. Keep the lease
// and unrelated streams alive while any authorized devices remain.
func (h *handler) pruneAllowed(d directory) error {
	invalid := func(id string) bool { return id == d.Self || d.Peers[id].ID == "" }
	if !slices.ContainsFunc(h.cfg.Allowed, invalid) {
		return nil
	}
	cfg := proto.CloneOf(h.cfg)
	cfg.Allowed = slices.DeleteFunc(cfg.Allowed, invalid)
	if _, _, err := h.store.Update(0, func(s settings) (settings, error) {
		s.Config = cfg
		if len(cfg.Allowed) == 0 {
			s.Endpoint = ""
		}
		return s, nil
	}); err != nil {
		return err
	}
	h.cfg = cfg
	if len(cfg.Allowed) == 0 {
		h.withdraw()
	}
	return nil
}

func (h *handler) apply(d directory) {
	h.dir = d
	for ticket := range h.handshakes {
		if !slices.ContainsFunc(d.Routes, func(g pathGrant) bool { return g.Ticket == ticket }) {
			delete(h.handshakes, ticket)
		}
	}
	h.offline = false
	for id, l := range h.links {
		p := d.Peers[id]
		if l.fp != p.FP || (l.outbound && (p.Address == "" || p.Address != l.address)) || (!l.outbound && (!d.Published || !slices.Contains(d.Accept, id))) {
			delete(h.links, id)
			go l.session.Close()
		}
	}
	for _, f := range h.streams {
		if !h.validGrant(f.grant) {
			f.stop()
		}
	}
	for id, p := range d.Peers {
		if p.Address != "" && len(p.FP) == 64 && h.links[id] == nil && !h.dialing[id] {
			if d.Published && slices.Contains(d.Accept, id) && d.Self > id {
				continue
			}
			h.dialing[id] = true
			go h.dial(p, h.identity)
		}
	}
}
