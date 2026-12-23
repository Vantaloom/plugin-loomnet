package public

import (
	"context"
	"errors"
	"net"
	"slices"
	"strconv"
	"time"

	"google.golang.org/protobuf/proto"

	"vantaloom.dev/plugins/loomnet/portmap"
	"vantaloom.dev/plugins/loomnet/reason"
	api "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_public/v1"
)

const (
	defaultPort = 443   // 只放行网页的网络也认得它
	oldPort     = 48443 // 3.1 及更早的默认值
	// Hub 每台设备十秒内只回连一次。
	testInterval = 11 * time.Second
	// 测通的结果 Hub 认两分钟。
	testValid = 100 * time.Second
)

// 443 被占用时依次建议的端口，都是常见的备用 HTTPS 端口。
var sparePorts = []uint32{8443, 9443, 10443, 2053, 2083, 2096}

func listen(c *api.PublicConfig) (net.Listener, error) {
	bind := net.ParseIP(c.Bind)
	if sharesPorts {
		if name, taken := portOwner(bind, uint16(c.Port)); taken {
			return nil, portProblem(reason.PortInUse, c, name)
		}
	}
	ln, err := net.Listen("tcp", bindAddress(c))
	switch {
	case errors.Is(err, errPortInUse):
		name, _ := portOwner(bind, uint16(c.Port))
		return nil, portProblem(reason.PortInUse, c, name)
	case errors.Is(err, errPortDenied):
		return nil, portProblem(reason.PortDenied, c, "")
	}
	return ln, err
}

func portProblem(code reason.Code, c *api.PublicConfig, owner string) error {
	e := reason.New(code, "TCP "+strconv.Itoa(int(c.Port))+" "+owner).With("port", strconv.Itoa(int(c.Port)))
	if owner != "" {
		e.With("owner", owner)
	}
	for _, port := range sparePorts {
		if port == c.Port {
			continue
		}
		if ln, err := net.Listen("tcp", net.JoinHostPort(c.Bind, strconv.Itoa(int(port)))); err == nil {
			ln.Close()
			e.With("suggest", strconv.Itoa(int(port)))
			break
		}
	}
	return e
}

// internetAdapter 是本机上网用的那块网卡：先找接着路由器的，没有路由器就找自己带公网地址的。
func (h *handler) internetAdapter() (*api.PublicInterface, error) {
	online := slices.DeleteFunc(h.interfaces(), func(a *api.PublicInterface) bool { return !a.Online })
	if local, err := portmap.LocalAddress(); err == nil {
		if i := slices.IndexFunc(online, func(a *api.PublicInterface) bool { return a.Address == local.String() }); i >= 0 {
			return online[i], nil
		}
	}
	if i := slices.IndexFunc(online, func(a *api.PublicInterface) bool { return onInternet(a.Address) }); i >= 0 {
		return online[i], nil
	}
	return nil, reason.New(reason.NICOffline, "")
}

var carrierNAT = net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

func onInternet(address string) bool {
	ip := net.ParseIP(address).To4()
	return ip != nil && ip.IsGlobalUnicast() && !ip.IsPrivate() && !carrierNAT.Contains(ip)
}

// openEntry 一次做完开放入口要的几步：选网卡、监听、请路由器转发。之后由 keepEntry 验证并发布。
// wanted 里的端口不为 0 时改用它，其余沿用已经保存的设置。
func (h *handler) openEntry(ctx context.Context, wanted *api.PublicConfig) error {
	h.mu.Lock()
	if !h.ready() {
		defer h.mu.Unlock()
		if h.issue != nil {
			return h.issue
		}
		return reason.New(reason.HubUnreachable, "")
	}
	c := proto.CloneOf(h.cfg)
	h.mu.Unlock()

	c.Listen = true
	manual := c.PublicPort != c.Port // 外面的端口单独设过
	if port := wanted.GetPort(); port != 0 {
		c.Port = port
	}
	if !manual {
		c.PublicPort = c.Port
	}
	err := h.pickAdapter(c)
	if err == nil {
		err = h.listenWith(c, true)
	}
	if err != nil {
		h.mu.Lock()
		h.refused = c
		h.mu.Unlock()
		return err
	}
	return h.forward(ctx)
}

func (h *handler) pickAdapter(c *api.PublicConfig) error {
	if h.available(c) {
		return nil
	}
	a, err := h.internetAdapter()
	if err != nil {
		return err
	}
	c.Adapter, c.Bind = a.Name, a.Address
	return nil
}

// stillRefused 说上次没开成的入口现在还是不是开不了。端口空出来、网卡连上了，原因就不再留着。
func (h *handler) stillRefused() error {
	if h.refused == nil {
		return nil
	}
	err := h.pickAdapter(h.refused)
	if err == nil {
		var ln net.Listener
		if ln, err = listen(h.refused); err == nil {
			ln.Close()
			h.refused = nil
		}
	}
	return err
}

// forward 请路由器把外面的端口转到本机，外面的端口以路由器给的为准。路由器不肯转发不算错：
// 也许已经在路由器上手动设好了，通不通由 Hub 从外面连一次才知道。
func (h *handler) forward(ctx context.Context) error {
	h.mu.Lock()
	c := h.cfg
	h.mapped = time.Now()
	h.mapNote = ""
	h.mu.Unlock()
	if onInternet(c.Bind) {
		return nil
	}
	outside := uint32(defaultPort) // 只放行网页的网络连得到的端口，先要它
	if c.PublicPort != c.Port {
		outside = c.PublicPort
	}
	st := h.mapper.AcquireOrRenew(ctx, uint16(c.Port), uint16(outside))
	if !st.Active && outside != c.Port {
		st = h.mapper.AcquireOrRenew(ctx, uint16(c.Port), uint16(c.Port))
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !st.Active {
		h.mapNote = "路由器没有自动转发端口（" + st.LastError + "）"
		return nil
	}
	if !onInternet(st.ExternalIP) {
		h.mapNote = "路由器外面还有一层网络（" + st.ExternalIP + "）"
	}
	if st.ExternalPort == c.PublicPort {
		return nil
	}
	c = proto.CloneOf(c)
	c.PublicPort = st.ExternalPort
	h.entryOK, h.testWait = false, 0
	return h.saveConfig(c)
}

func (h *handler) saveConfig(c *api.PublicConfig) error {
	if _, _, err := h.store.Update(0, func(s settings) (settings, error) { s.Config = c; return s, nil }); err != nil {
		return err
	}
	h.cfg = c
	return nil
}

// listenWith 按 c 监听并保存，open 表示验证通过后要发布并一直保持。端口占用这类问题在这里就报出来，原来的设置不动。
func (h *handler) listenWith(c *api.PublicConfig, open bool) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	ln := h.listener
	if c.Listen && (ln == nil || bindAddress(c) != ln.Addr().String()) {
		var err error
		if ln, err = listen(c); err != nil {
			return err
		}
	}
	_, _, err := h.store.Update(0, func(settings) (settings, error) {
		return settings{Account: h.dir.Account + "/" + h.dir.Self, Config: c, Open: open}, nil
	})
	if err != nil {
		if ln != nil && ln != h.listener {
			ln.Close()
		}
		return err
	}
	if h.listener != nil && (ln != h.listener || !c.Listen) {
		h.listener.Close()
		h.listener = nil
	}
	if c.Listen && h.listener != ln {
		h.listener = ln
		go h.accept(ln)
	}
	h.cfg, h.keepOpen = c, open
	h.entryIssue, h.refused, h.entryOK, h.testWait = nil, nil, false, 0
	h.withdraw()
	return nil
}

// verify 让 Hub 从外面连一次入口，成功就发布。还没有批准过的连线时没有设备会来，等有了再发布。
func (h *handler) verify(ctx context.Context) error {
	h.mu.Lock()
	h.tested = time.Now()
	h.testWait = min(5*time.Minute, max(testInterval, 2*h.testWait)) // 一直不通的入口不要老去麻烦 Hub
	h.mu.Unlock()
	d, err := h.fetch(ctx, "test")
	h.mu.Lock()
	if err != nil {
		defer h.mu.Unlock()
		h.entryOK = false
		if reason.Of(err) == reason.PublicPortClosed && h.mapNote != "" {
			err = reason.New(reason.PublicPortClosed, h.mapNote).With("side", "other")
		}
		return err
	}
	h.entryOK, h.testWait = true, 0
	h.dir.Verified, h.dir.Endpoint, h.dir.Latency = d.Verified, d.Endpoint, d.Latency
	approved := h.approved
	h.mu.Unlock()
	if approved == 0 {
		return nil
	}
	return h.publish(ctx)
}

func (h *handler) publish(ctx context.Context) error {
	d, err := h.fetch(ctx, "publish")
	if err != nil {
		h.mu.Lock()
		h.entryOK = false // Hub 不认了，下次重测
		h.mu.Unlock()
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.apply(d)
	return nil
}

// keepEntry 在每次和 Hub 同步之后运行：换了地址就重新监听，没有发布的入口去验证，快到期的转发续上。
func (h *handler) keepEntry(ctx context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.cfg.Listen {
		return h.stillRefused()
	}
	if !h.available(h.cfg) {
		moved := h.adapterAddress(h.cfg)
		if h.listener != nil {
			h.listener.Close()
			h.listener = nil
		}
		h.entryOK, h.testWait = false, 0
		if moved == "" {
			h.withdraw()
			return reason.New(reason.NICOffline, h.cfg.Adapter)
		}
		// 路由器给这块网卡换了地址，入口跟过去。
		c := proto.CloneOf(h.cfg)
		c.Bind = moved
		if err := h.saveConfig(c); err != nil {
			return err
		}
	}
	if h.listener == nil {
		ln, err := listen(h.cfg)
		if err != nil {
			h.withdraw()
			return err
		}
		h.listener = ln
		go h.accept(ln)
	}
	if !h.keepOpen {
		return nil
	}
	if time.Since(h.mapped) > 2*time.Minute {
		h.mu.Unlock()
		err := h.forward(ctx)
		h.mu.Lock()
		if err != nil {
			return err
		}
	}
	if h.dir.Published || h.withdrawPending || h.entryOK && h.approved == 0 {
		return nil
	}
	if h.entryOK && time.Since(h.tested) < testValid { // 测过之后才有人被批准，不用重测
		h.mu.Unlock()
		err := h.publish(ctx)
		h.mu.Lock()
		return err
	}
	if time.Since(h.tested) < max(testInterval, h.testWait) {
		return h.entryIssue // 还没到再试的时候，原因不变
	}
	h.mu.Unlock()
	err := h.verify(ctx)
	h.mu.Lock()
	return err
}

// adapterAddress 是选定的网卡现在的地址，网卡不在线时为空。
func (h *handler) adapterAddress(c *api.PublicConfig) string {
	v4 := net.ParseIP(c.Bind).To4() != nil
	for _, a := range h.interfaces() {
		if a.Name == c.Adapter && a.Online && (net.ParseIP(a.Address).To4() != nil) == v4 {
			return a.Address
		}
	}
	return ""
}

// closeEntry 关掉入口，路由器上的转发也收回。
func (h *handler) closeEntry() error {
	h.mu.Lock()
	c := proto.CloneOf(h.cfg)
	h.mu.Unlock()
	c.Listen = false
	if err := h.listenWith(c, false); err != nil {
		return err
	}
	h.mapper.Release()
	return nil
}
