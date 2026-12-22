package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"

	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	lanv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_lan/v1"
	p2pv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_p2p/v1"
	publicv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_public/v1"
	"vantaloom.dev/sdk/go/pluginapi"
)

// What another machine may ask of this one. A method that is on neither list fails the test: decide, and unless it only
// reads, say so in the access of plugin.json.
var openToPeers = map[string]bool{
	"/vantaloom.plugins.loomnet.v1.LoomNetService/GetFleetSnapshot":                     true,
	"/vantaloom.plugins.loomnet.v1.LoomNetService/SyncHubFleet":                         true,
	"/vantaloom.plugins.loomnet.v1.LoomNetService/ProbePeerRoutes":                      true,
	"/vantaloom.plugins.loomnet.v1.LoomNetCoordinatorService/RelayP2pSignalingOverMesh": true,
	"/vantaloom.plugins.loomnet_lan.v1.LoomNetLanService/GetLanSnapshot":                true,
	"/vantaloom.plugins.loomnet_lan.v1.LoomNetLanService/ScanLanNow":                    true,
	"/vantaloom.plugins.loomnet_p2p.v1.LoomNetP2pService/GetP2pSnapshot":                true,
	"/vantaloom.plugins.loomnet_p2p.v1.LoomNetP2pService/ProbeNatProfile":               true,
}

func TestOtherMachinesOnlyReachWhatIsMeantForThem(t *testing.T) {
	files := map[string][]protoreflect.FileDescriptor{
		"builtin.loomnet":        {loomnetv1.File_vantaloom_plugins_loomnet_v1_loomnet_proto, loomnetv1.File_vantaloom_plugins_loomnet_v1_loomnet_coordinator_proto},
		"builtin.loomnet-lan":    {lanv1.File_vantaloom_plugins_loomnet_lan_v1_loomnet_lan_proto, loomnetv1.File_vantaloom_plugins_loomnet_v1_loomnet_coordinator_proto},
		"builtin.loomnet-p2p":    {p2pv1.File_vantaloom_plugins_loomnet_p2p_v1_loomnet_p2p_proto, loomnetv1.File_vantaloom_plugins_loomnet_v1_loomnet_coordinator_proto},
		"builtin.loomnet-public": {publicv1.File_vantaloom_plugins_loomnet_public_v1_loomnet_public_proto, loomnetv1.File_vantaloom_plugins_loomnet_v1_loomnet_coordinator_proto},
	}
	seen := map[string]bool{}
	for id, descriptors := range files {
		raw, err := os.ReadFile(filepath.Join("plugins", id, "plugin.json"))
		if err != nil {
			t.Fatal(err)
		}
		var manifest struct {
			Access pluginapi.Access `json:"access"`
		}
		if err := json.Unmarshal(raw, &manifest); err != nil {
			t.Fatal(err)
		}
		if err := manifest.Access.Check(); err != nil {
			t.Errorf("%s: %v", id, err)
		}
		for _, file := range descriptors {
			for i := range file.Services().Len() {
				service := file.Services().Get(i)
				// Both are in one file; the hub serves the coordinator, the three links the provider.
				if name := service.Name(); id == "builtin.loomnet" && name == "LoomTransportProviderService" || id != "builtin.loomnet" && name == "LoomNetCoordinatorService" {
					continue
				}
				for j := range service.Methods().Len() {
					path := "/" + string(service.FullName()) + "/" + string(service.Methods().Get(j).Name())
					seen[path] = true
					if got := manifest.Access.Allows(path, []string{pluginapi.CallerPeers}); got != openToPeers[path] {
						t.Errorf("%s: other machines may call %s: %v, want %v", id, path, got, openToPeers[path])
					}
				}
			}
		}
	}
	for path := range openToPeers {
		if !seen[path] {
			t.Errorf("%s does not exist", path)
		}
	}
}
