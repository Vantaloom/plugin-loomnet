// Package core is builtin.loomnet: which machines there are, who may use what, and the routes between them, also over
// several hops.
package core

import (
	"net/http"

	"vantaloom.dev/plugins/loomnet/core/service"
	"vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1/loomnetv1connect"
	"vantaloom.dev/sdk/go/plugin"
	"vantaloom.dev/sdk/go/transport"
)

// Mount starts builtin.loomnet.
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

	path, h := loomnetv1connect.NewLoomNetServiceHandler(svc, transport.DefaultHandlerOptions()...)
	mux.Handle(path, svc.WrapMux(h))
	coordPath, coordH := loomnetv1connect.NewLoomNetCoordinatorServiceHandler(svc, transport.DefaultHandlerOptions()...)
	mux.Handle(coordPath, svc.WrapMux(coordH))
	mux.Handle("/", svc.WrapMux(http.NotFoundHandler()))
	return nil
}
