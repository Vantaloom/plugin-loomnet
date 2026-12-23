package portmap

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"net"
	"os"
	"strconv"
	"strings"
)

// gateway 读内核路由表里跃点最少的默认路由。
func gateway() (net.IP, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var best net.IP
	least := -1
	for lines := bufio.NewScanner(f); lines.Scan(); {
		// Iface Destination Gateway Flags RefCnt Use Metric Mask …，地址是小端十六进制
		row := strings.Fields(lines.Text())
		if len(row) < 8 || row[1] != "00000000" || row[7] != "00000000" {
			continue
		}
		raw, err := hex.DecodeString(row[2])
		metric, metricErr := strconv.Atoi(row[6])
		if err != nil || metricErr != nil || len(raw) != 4 {
			continue
		}
		ip := make(net.IP, 4)
		binary.LittleEndian.PutUint32(ip, binary.BigEndian.Uint32(raw))
		if ip.IsPrivate() && (least < 0 || metric < least) {
			best, least = ip, metric
		}
	}
	if best == nil {
		return nil, errNoGateway
	}
	return best, nil
}
