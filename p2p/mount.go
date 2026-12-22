// Package p2p is builtin.loomnet-p2p: NAT classification with several STUN witnesses, hole punching, and direct QUIC links
// pinned to the key of the other side.
package p2p

import (
	"net/http"

	"vantaloom.dev/plugins/loomnet/p2p/service"
	"vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1/loomnetv1connect"
	"vantaloom.dev/proto/gen/vantaloom/plugins/loomnet_p2p/v1/loomnet_p2pv1connect"
	"vantaloom.dev/sdk/go/plugin"
	"vantaloom.dev/sdk/go/transport"
)

// Mount starts builtin.loomnet-p2p.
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

	p2pPath, p2pH := loomnet_p2pv1connect.NewLoomNetP2PServiceHandler(svc, transport.DefaultHandlerOptions()...)
	mux.Handle(p2pPath, svc.WrapMux(p2pH))
	provPath, provH := loomnetv1connect.NewLoomTransportProviderServiceHandler(svc, transport.DefaultHandlerOptions()...)
	mux.Handle(provPath, svc.WrapMux(provH))
	mux.Handle("/", svc.WrapMux(http.NotFoundHandler()))
	return nil
}
