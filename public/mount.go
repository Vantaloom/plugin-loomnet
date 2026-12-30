package public

import (
	"bytes"
	"connectrpc.com/connect"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"vantaloom.dev/plugins/loomnet/egress"
	"vantaloom.dev/plugins/loomnet/portmap"
	"vantaloom.dev/plugins/loomnet/reason"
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
	Endpoint string // 3.1 及更早：发布过的入口，非空就是要保持开放
	Config   *api.PublicConfig
	Open     bool // 要一直保持开放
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
	issue              error             // 和 Hub 同步的问题
	entryIssue         error             // 本机入口的问题
	refused            *api.PublicConfig // 没开成的入口的设置
	keepOpen           bool              // 入口要一直保持开放
	entryOK            bool              // Hub 从外面连通过
	approved           int               // Hub 上批准过的连线涉及几台设备
	tested, mapped     time.Time
	testWait           time.Duration
	mapNote            string
	mapper             *portmap.Mapper
	proxy              egress.Proxy
	interfaces         func() []*api.PublicInterface
	withdrawPending    bool
	offline            bool
	links              map[string]*link
	dialing            map[string]bool
	yielded            map[string]time.Time // 两边都有入口时，让对方先连的起始时间
	failures           map[string]dialFailure
	retry              chan struct{}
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
	h.retry = make(chan struct{}, 1)
	h.store = store
	h.coordinator = env.CapabilityClient("loomnet")
	h.proxy = egress.Default(env)
	release := env.StayAwake("loomnet.transport.public")
	scope.OnDispose(func() { defer release(); h.shutdown() })
	mux.Handle(rpc.NewLoomNetPublicServiceHandler(h, transport.DefaultHandlerOptions()...))
	mux.Handle(loomnetv1connect.NewLoomTransportProviderServiceHandler(h, transport.DefaultHandlerOptions()...))
	mux.HandleFunc(loomwire.InternalTransportRoundTripPath, h.roundTrip)
	go h.loop()
	return nil
}

func defaults() *api.PublicConfig {
	return &api.PublicConfig{Port: defaultPort, PublicPort: defaultPort, Relay: true, Limit: 16, Mbps: 50}
}
func newHandler(ctx context.Context, env plugin.RuntimeEnv) *handler {
	return &handler{ctx: ctx, env: env, local: transport.NewH2CLoopbackClient(), cfg: defaults(), handshakes: map[string]int64{}, offline: true, links: map[string]*link{}, dialing: map[string]bool{}, yielded: map[string]time.Time{}, failures: map[string]dialFailure{}, mapper: portmap.New(portmap.Options{Protocol: portmap.TCP}), interfaces: interfaces, streams: map[string]*flow{}, slots: make(chan struct{}, 256), handshakesInFlight: make(chan struct{}, 64), traffic: loomwire.NewTrafficTracker(), pacer: loomwire.NewQosPacer()}
}

func (h *handler) shutdown() {
	h.op.Lock()
	defer h.op.Unlock()
	h.mu.Lock()
	published := h.dir.Published
	h.reset()
	h.mu.Unlock()
	h.mapper.Release()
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
	h.approved = 0
	h.keepOpen, h.entryOK, h.entryIssue, h.refused = false, false, nil, nil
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
		case <-h.retry:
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
				h.issue = reason.New(reason.HubUnreachable, "Hub 的授权已过期")
			}
			h.mu.Unlock()
		}
	}
}

// approvedHeader 是协调器附在回应上的数：Hub 上批准过的连线涉及几台设备。
const approvedHeader = "X-Vantaloom-Loomnet-Approved"

type hubProblem struct {
	Error string
	Code  string // 新版 Hub 直接给编号
}

func (p hubProblem) reason(status int) error {
	if code := reason.Code(p.Code); reason.Text(code) != "" {
		why := reason.New(code, p.Error)
		if code == reason.PublicPortClosed || code == reason.EntryBlocked {
			why.With("side", "other") // 说的是本机的入口
		}
		return why
	}
	switch {
	case status == http.StatusUnauthorized:
		return reason.New(reason.SignedOut, "")
	case p.Error == "公网 TCP 回连或设备 TLS 身份校验失败", p.Error == "公网入口挑战校验失败", strings.HasPrefix(p.Error, "Hub 未直接观察到"):
		return reason.New(reason.PublicPortClosed, p.Error).With("side", "other")
	case p.Error == "":
		p.Error = "HTTP " + strconv.Itoa(status)
	}
	if status >= 500 {
		return reason.New(reason.HubUnreachable, p.Error)
	}
	return errors.New(p.Error)
}

func (h *handler) fetch(ctx context.Context, action string) (directory, error) {
	h.mu.Lock()
	c := h.cfg
	cmd := publicCommand{Action: action, Published: h.dir.Published, Host: c.Host, Port: int(c.PublicPort), Relay: c.Relay, Limit: int(c.Limit), Mbps: int(c.Mbps)}
	if action == "withdraw" || action == "status" || h.dir.Account == "" {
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
		return directory{}, reason.Wrap(reason.HubUnreachable, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return directory{}, err
	}
	if resp.StatusCode != 200 {
		var msg hubProblem
		_ = json.Unmarshal(raw, &msg)
		// Hub validates membership before returning the updated directory.
		// Re-read it without stale device IDs, then renew on the next tick.
		if action == "sync" && ((resp.StatusCode == 403 && msg.Error == "只允许同账号的其他设备") ||
			(resp.StatusCode == 400 && msg.Error == "链路数据错误")) {
			return h.fetch(ctx, "status")
		}
		if resp.StatusCode == 401 || resp.StatusCode == 403 {
			h.mu.Lock()
			h.reset() // 重新登录同一个账号后按保存的设置恢复
			h.cfg = defaults()
			h.mu.Unlock()
		}
		return directory{}, msg.reason(resp.StatusCode)
	}
	var d directory
	if json.Unmarshal(raw, &d) != nil || d.Self == "" || d.Account == "" || d.Deadline <= time.Now().UnixMilli() {
		return directory{}, errors.New("Hub 公网授权无效")
	}
	approved, err := strconv.Atoi(resp.Header.Get(approvedHeader))
	if err != nil {
		return directory{}, errors.New("协调器没有给出批准的设备数")
	}
	h.mu.Lock()
	h.approved = approved
	h.mu.Unlock()
	return d, nil
}

func (h *handler) refresh(action string) {
	ctx, cancel := context.WithTimeout(h.ctx, 8*time.Second)
	defer cancel()
	err := h.sync(ctx, action)
	var entryIssue error
	if err == nil {
		entry, done := context.WithTimeout(h.ctx, 12*time.Second)
		entryIssue = h.keepEntry(entry)
		done()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.issue = err // 已有的连接用到 Hub 给的期限为止，偶尔同步失败一次不拆
	if err == nil {
		h.entryIssue = entryIssue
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
		}
	}
	h.mu.Unlock()
	d, err := h.fetch(ctx, action)
	if err != nil {
		return err
	}
	if d.Peers[d.Self].FP != id.SPKIFingerprint {
		return reason.New(reason.KeyMismatch, "Hub 登记的本机公钥不一致")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dir.Account != d.Account || h.dir.Self != d.Self {
		h.reset()
		saved, _ := h.store.Get()
		h.cfg = defaults()
		if saved.Account == d.Account+"/"+d.Self && saved.Config != nil {
			h.cfg = saved.Config
			h.keepOpen = saved.Open || saved.Endpoint != ""
			if !h.cfg.Listen && h.cfg.Port == oldPort && h.cfg.PublicPort == oldPort {
				h.cfg.Port, h.cfg.PublicPort = defaultPort, defaultPort // 从没用过的旧默认值
			}
		}
	}
	if action == "withdraw" {
		h.withdrawPending = false
	}
	if action == "status" && (!h.keepOpen || !h.cfg.Listen) {
		h.withdrawPending = d.Published
	}
	if h.withdrawPending {
		d.Published = false
		d.Accept = nil
	}
	h.apply(d)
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
		if p.Address != "" && len(p.FP) == 64 && h.links[id] == nil && !h.dialing[id] && !h.resting(p) {
			// 两边都有入口时只由一边连，免得各连一条互相顶掉。那一边十秒还没连上，就自己连。
			if d.Published && slices.Contains(d.Accept, id) && d.Self > id {
				if h.yielded[id].IsZero() {
					h.yielded[id] = time.Now()
				}
				if time.Since(h.yielded[id]) < 10*time.Second {
					continue
				}
			}
			h.dialing[id] = true
			go h.dial(p, h.identity)
		}
	}
}
