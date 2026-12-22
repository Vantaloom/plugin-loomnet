// Several computers used as one: the hub of it and three ways to connect, four plugins in one program.
package main

import (
	"vantaloom.dev/plugins/loomnet/core"
	"vantaloom.dev/plugins/loomnet/lan"
	"vantaloom.dev/plugins/loomnet/p2p"
	"vantaloom.dev/plugins/loomnet/public"
	"vantaloom.dev/sdk/go/plugin"
)

func main() {
	plugin.RunSuite(map[string]plugin.MountFunc{
		"builtin.loomnet":        core.Mount,
		"builtin.loomnet-lan":    lan.Mount,
		"builtin.loomnet-p2p":    p2p.Mount,
		"builtin.loomnet-public": public.Mount,
	})
}
