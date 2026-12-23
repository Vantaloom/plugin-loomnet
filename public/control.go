package public

import (
	"cmp"
	"connectrpc.com/connect"
	"context"
	"errors"
	"net"
	"slices"
	"strconv"
	api "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_public/v1"
)

func interfaces() []*api.PublicInterface {
	var rows []*api.PublicInterface
	adapters, _ := net.Interfaces()
	for _, a := range adapters {
		if a.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := a.Addrs()
		for _, addr := range addrs {
			ip, _, err := net.ParseCIDR(addr.String())
			if err == nil && ip.IsGlobalUnicast() {
				rows = append(rows, &api.PublicInterface{Name: a.Name, Address: ip.String(), Online: a.Flags&net.FlagUp != 0})
			}
		}
	}
	return rows
}
func (h *handler) available(c *api.PublicConfig) bool {
	return slices.ContainsFunc(h.interfaces(), func(a *api.PublicInterface) bool { return a.Name == c.Adapter && a.Address == c.Bind && a.Online })
}
func bindAddress(c *api.PublicConfig) string {
	return net.JoinHostPort(c.Bind, strconv.Itoa(int(c.Port)))
}

func (h *handler) save(c *api.PublicConfig) error {
	if c == nil || c.Port < 1 || c.Port > 65535 || c.PublicPort < 1 || c.PublicPort > 65535 || c.Limit < 1 || c.Limit > 256 || c.Mbps < 1 || c.Mbps > 10000 || len(c.Host) > 253 {
		return errors.New("端口、域名或配额无效")
	}
	if c.Listen && !h.available(c) {
		return errors.New("请选择在线网卡")
	}
	h.mu.Lock()
	ready, open := h.ready(), c.Listen && h.keepOpen // 开着的入口改完设置接着开
	h.mu.Unlock()
	if !ready {
		return errors.New("需要先登录并同步 Hub")
	}
	c.Allowed = nil // 旧界面还会带上。谁能连由 Hub 上批准的连线决定
	return h.listenWith(c, open)
}

func (h *handler) withdraw() {
	h.withdrawPending = true
	h.dir.Published = false
	h.dir.Verified = 0
	h.dir.Endpoint = ""
	h.dir.Accept = nil
	h.dir.Routes = nil
	for id, l := range h.links {
		if !l.outbound {
			delete(h.links, id)
			go l.session.Close()
		}
	}
	for _, f := range h.streams {
		f.stop()
	}
}

func (h *handler) problem() string {
	if h.issue != nil {
		return h.issue.Error()
	}
	if h.entryIssue != nil {
		return h.entryIssue.Error()
	}
	return ""
}

func (h *handler) PublicControl(ctx context.Context, r *connect.Request[api.PublicControlRequest]) (*connect.Response[api.PublicControlResponse], error) {
	action := r.Msg.Action
	if action != "status" {
		h.op.Lock()
		defer h.op.Unlock()
		switch action {
		case "save":
			if err := h.save(r.Msg.Config); err != nil {
				return nil, connect.NewError(connect.CodeInvalidArgument, err)
			}
			action = "withdraw"
		case "disconnect":
			h.mu.Lock()
			f := h.streams[r.Msg.StreamId]
			if f != nil {
				f.stop()
			}
			h.mu.Unlock()
			if f == nil {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("流已结束"))
			}
		case "open":
			if err := h.openEntry(ctx, r.Msg.Config); err != nil {
				h.mu.Lock()
				h.entryIssue = err
				h.mu.Unlock()
				action = "status"
			} else {
				action = "sync"
			}
		case "close":
			if err := h.closeEntry(); err != nil {
				return nil, connect.NewError(connect.CodeInternal, err)
			}
			action = "withdraw"
		default:
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("未知操作"))
		}
		if action != "disconnect" && action != "status" {
			h.refresh(action)
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	d := h.dir
	res := &api.PublicControlResponse{Config: h.cfg, Interfaces: h.interfaces(), Listening: h.listener != nil, Published: d.Published, Verified: d.Verified, Endpoint: d.Endpoint, Latency: d.Latency, Issue: h.problem(), TotalBytes: h.total.Load()}
	for id, p := range d.Peers {
		if id != d.Self {
			res.Devices = append(res.Devices, &api.PublicDevice{Id: id, Name: p.Name, Connected: h.links[id] != nil})
		}
	}
	slices.SortFunc(res.Devices, func(a, b *api.PublicDevice) int { return cmp.Compare(a.Id, b.Id) })
	for id, f := range h.streams {
		if !f.relay {
			continue
		}
		g := f.grant
		res.Streams = append(res.Streams, &api.PublicStream{Id: id, Path: d.Peers[g.From].Name + " → " + d.Peers[g.Via].Name + " → " + d.Peers[g.To].Name, Bytes: f.bytes.Load(), Rate: f.rate.Load()})
	}
	return connect.NewResponse(res), nil
}
