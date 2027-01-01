// Package lan is builtin.loomnet-lan: signed discovery on the local network, port mapping (PCP, NAT-PMP, UPnP) and
// direct QUIC links.
package lan

import (
	"net/http"

	"vantaloom.dev/plugins/loomnet/lan/service"
	"vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1/loomnetv1connect"
	"vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_lan/v1/loomnet_lanv1connect"
	"vantaloom.dev/sdk/go/plugin"
)

// Mount starts builtin.loomnet-lan.
func Mount(env plugin.RuntimeEnv, scope *plugin.Scope, mux *http.ServeMux) error {
	svc, err := service.NewHandler(scope.Context(), env.DataDir, service.Options{
		Env:           env,
		KernelURL:     env.KernelURL,
		InternalToken: env.InternalToken,
	})
	if err != nil {
		return err
	}
	scope.OnDispose(func() {
		svc.Close()
	})

	lanPath, lanH := loomnet_lanv1connect.NewLoomNetLanServiceHandler(svc, env.HandlerOptions()...)
	mux.Handle(lanPath, svc.WrapMux(lanH))
	provPath, provH := loomnetv1connect.NewLoomTransportProviderServiceHandler(svc, env.HandlerOptions()...)
	mux.Handle(provPath, svc.WrapMux(provH))
	mux.Handle("/", svc.WrapMux(http.NotFoundHandler()))
	return nil
}
