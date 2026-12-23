package portmap

import (
	"net"
	"syscall"

	"golang.org/x/net/route"
)

// gateway 读系统路由表里的默认路由。
func gateway() (net.IP, error) {
	raw, err := route.FetchRIB(syscall.AF_INET, route.RIBTypeRoute, 0)
	if err != nil {
		return nil, err
	}
	messages, err := route.ParseRIB(route.RIBTypeRoute, raw)
	if err != nil {
		return nil, err
	}
	for _, message := range messages {
		m, ok := message.(*route.RouteMessage)
		if !ok || len(m.Addrs) <= syscall.RTAX_GATEWAY {
			continue
		}
		to, isDefault := m.Addrs[syscall.RTAX_DST].(*route.Inet4Addr)
		via, hasGateway := m.Addrs[syscall.RTAX_GATEWAY].(*route.Inet4Addr)
		if isDefault && hasGateway && to.IP == [4]byte{} {
			if ip := net.IP(via.IP[:]); ip.IsPrivate() {
				return ip, nil
			}
		}
	}
	return nil, errNoGateway
}
