package public

import (
	"bytes"
	"context"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"

	"vantaloom.dev/sdk/go/proc"
)

const (
	errPortInUse  = syscall.EADDRINUSE
	errPortDenied = syscall.EACCES
	sharesPorts   = false
)

// portOwner 说明这个 TCP 端口有没有被监听、被哪个程序监听。别的用户的进程查不到，名字为空。
func portOwner(_ net.IP, port uint16) (name string, taken bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var out bytes.Buffer
	p, err := proc.Start(ctx, proc.Spec{Path: "/usr/sbin/lsof", Args: []string{"-nP", "-iTCP:" + strconv.Itoa(int(port)), "-sTCP:LISTEN", "-Fc"}, Stdout: &out})
	if err != nil {
		return "", false
	}
	_ = p.Wait() // 没有匹配时退出码也不是 0，只看输出
	for line := range strings.Lines(out.String()) {
		if command, ok := strings.CutPrefix(strings.TrimSpace(line), "c"); ok {
			return command, true
		}
	}
	return "", false
}
