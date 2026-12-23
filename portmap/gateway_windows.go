package portmap

import (
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

// gateway 取接着路由器的真实网卡（有线或无线）里跃点最少的那个。代理和虚拟机的虚拟网卡不算。
func gateway() (net.IP, error) {
	const flags = windows.GAA_FLAG_INCLUDE_GATEWAYS | windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_DNS_SERVER
	size := uint32(16 << 10)
	var buf []byte
	for {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_INET, flags, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return nil, err
		}
		break
	}
	var best net.IP
	var least uint32
	for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil; a = a.Next {
		if a.OperStatus != windows.IfOperStatusUp || a.IfType != windows.IF_TYPE_ETHERNET_CSMACD && a.IfType != windows.IF_TYPE_IEEE80211 {
			continue
		}
		for g := a.FirstGatewayAddress; g != nil; g = g.Next {
			ip := g.Address.IP().To4()
			if ip.IsPrivate() && (best == nil || a.Ipv4Metric < least) {
				best, least = append(net.IP(nil), ip...), a.Ipv4Metric
			}
		}
	}
	if best == nil {
		return nil, errNoGateway
	}
	return best, nil
}
