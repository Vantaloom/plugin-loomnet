package mesh

import (
	"crypto/rand"
	"net"
	"strings"
)

func makeSeedEntropy(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// PrimaryLANIP returns the machine's primary non-loopback IPv4 address on the local network.
func PrimaryLANIP() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "127.0.0.1"
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		nameLower := strings.ToLower(iface.Name)
		if strings.Contains(nameLower, "docker") || strings.Contains(nameLower, "veth") || strings.Contains(nameLower, "wsl") {
			continue
		}
		addrs, aErr := iface.Addrs()
		if aErr != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 != nil && !ip4.IsLoopback() && !ip4.IsLinkLocalUnicast() {
				return ip4.String()
			}
		}
	}
	return "127.0.0.1"
}

// IsRFC1918OrLoopback reports whether hostPort points to a LAN or loopback IP.
func IsRFC1918OrLoopback(hostPort string) bool {
	host, _, err := net.SplitHostPort(hostPort)
	if err != nil {
		host = hostPort
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".local")
	}
	return ip.IsLoopback() || ip.IsPrivate()
}
