package public

import (
	"encoding/binary"
	"net"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	errPortInUse  = windows.WSAEADDRINUSE
	errPortDenied = windows.WSAEACCES
	// 别的程序监听 0.0.0.0 时，Windows 仍允许再监听同端口的具体地址，然后悄悄把它的连接抢过来。
	sharesPorts = true
)

var getExtendedTCPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

// portOwner 说明 bind 上的这个 TCP 端口有没有被监听、被哪个程序监听。程序名查不到时为空。
func portOwner(bind net.IP, port uint16) (name string, taken bool) {
	// 每行的大小，以及地址、端口、进程号的位置：MIB_TCPROW_OWNER_PID、MIB_TCP6ROW_OWNER_PID
	for _, t := range []struct{ family, size, addr, addrLen, port, pid int }{{windows.AF_INET, 24, 4, 4, 8, 20}, {windows.AF_INET6, 56, 0, 16, 20, 52}} {
		table := tcpListeners(uintptr(t.family))
		if len(table) < 4 {
			continue
		}
		rows := table[4:]
		for range binary.LittleEndian.Uint32(table) {
			if len(rows) < t.size {
				break
			}
			on := net.IP(rows[t.addr : t.addr+t.addrLen])
			if binary.BigEndian.Uint16(rows[t.port:]) == port && (on.IsUnspecified() || on.Equal(bind)) {
				return processName(binary.LittleEndian.Uint32(rows[t.pid:])), true
			}
			rows = rows[t.size:]
		}
	}
	return "", false
}

func tcpListeners(family uintptr) []byte {
	const ownerPIDListener = 3
	size := uint32(32 << 10)
	for range 4 { // 两次调用之间表会变大
		buf := make([]byte, size)
		code, _, _ := getExtendedTCPTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, family, ownerPIDListener, 0)
		switch windows.Errno(code) {
		case windows.ERROR_SUCCESS:
			return buf
		case windows.ERROR_INSUFFICIENT_BUFFER:
			continue
		}
		return nil
	}
	return nil
}

func processName(pid uint32) string {
	if pid == 4 {
		return "Windows (http.sys)" // IIS、WinRM 等由它代为监听
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(process)
	path := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(path))
	if windows.QueryFullProcessImageName(process, 0, &path[0], &size) != nil {
		return ""
	}
	name := filepath.Base(windows.UTF16ToString(path[:size]))
	return strings.TrimSuffix(name, filepath.Ext(name))
}
