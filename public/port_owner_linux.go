package public

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	errPortInUse  = syscall.EADDRINUSE
	errPortDenied = syscall.EACCES
	sharesPorts   = false
)

// portOwner 说明这个 TCP 端口有没有被监听、被哪个程序监听。别的用户的进程只有 root 能看，查不到时名字为空。
func portOwner(_ net.IP, port uint16) (name string, taken bool) {
	const listening = "0A"
	suffix := fmt.Sprintf(":%04X", port)
	sockets := map[string]bool{}
	for _, table := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		raw, _ := os.ReadFile(table)
		for line := range strings.Lines(string(raw)) {
			// sl local_address rem_address st tx:rx tr:tm retrnsmt uid timeout inode
			if row := strings.Fields(line); len(row) > 9 && strings.HasSuffix(row[1], suffix) && row[3] == listening {
				sockets["socket:["+row[9]+"]"] = true
			}
		}
	}
	if len(sockets) == 0 {
		return "", false
	}
	files, _ := filepath.Glob("/proc/[0-9]*/fd/*")
	for _, fd := range files {
		if target, err := os.Readlink(fd); err == nil && sockets[target] {
			comm, _ := os.ReadFile(filepath.Join(filepath.Dir(filepath.Dir(fd)), "comm"))
			return strings.TrimSpace(string(comm)), true
		}
	}
	return "", true
}
