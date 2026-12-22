package service

import (
	"context"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"vantaloom.dev/sdk/go/loomwire"
	"vantaloom.dev/sdk/go/node"
	"vantaloom.dev/sdk/go/transport"
)

func (h *Handler) openExternalTransportStream(ctx context.Context, peerID, expectedSPKI string, streamKind byte) (io.ReadWriteCloser, error) {
	if h.kernelURL == "" || h.internalToken == "" {
		return nil, node.ErrNodeOffline
	}
	h.tpMu.RLock()
	var candidateProviders []string
	for _, prefOrder := range []string{"lan", "p2p"} {
		if tp, ok := h.transportProviders[prefOrder]; ok && tp.summary.GetEnabled() {
			if lnk, has := tp.links[peerID]; has && lnk.GetConnected() {
				candidateProviders = append(candidateProviders, prefOrder)
			}
		}
	}
	for provID, tp := range h.transportProviders {
		// Public transport accepts only individually authorized end-to-end RPCs.
		if provID != "public" && tp.summary.GetEnabled() && !slices.Contains(candidateProviders, provID) {
			candidateProviders = append(candidateProviders, provID)
		}
	}
	h.tpMu.RUnlock()

	var lastErr error
	for _, provID := range candidateProviders {
		st, err := loomwire.OpenInternalTransportStream(
			ctx,
			h.transportCapHTTPClient(provID),
			h.kernelURL,
			peerID,
			expectedSPKI,
			streamKind,
		)
		if err == nil {
			return st, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, node.ErrNodeOffline
}

func (h *Handler) serveInternalInboundStream(w http.ResponseWriter, r *http.Request) {
	caller := strings.TrimSpace(r.Header.Get(transport.CallerPluginHeader))
	if !isAllowedTransportCaller(caller) {
		http.Error(w, "forbidden transport caller", http.StatusForbidden)
		return
	}
	peerSPKI := strings.ToLower(strings.TrimSpace(r.Header.Get(loomwire.HeaderTransportPeerSPKI)))
	kindInt, err := strconv.Atoi(strings.TrimSpace(r.Header.Get(loomwire.HeaderTransportKind)))
	if err != nil || len(peerSPKI) != 64 || kindInt <= 0 || kindInt > 255 {
		http.Error(w, "invalid inbound stream headers", http.StatusBadRequest)
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.EnableFullDuplex()

	w.Header().Set("Content-Type", "application/vnd.vantaloom.rawstream")
	w.WriteHeader(http.StatusOK)
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}

	rwc := &httpServerDuplexStream{
		r:       r.Body,
		w:       w,
		flusher: w.(http.Flusher),
	}
	h.meshNode.HandleExternalInboundStream(loomwire.WrapStream(rwc), peerSPKI, byte(kindInt))
}

type httpServerDuplexStream struct {
	r       io.Reader
	w       io.Writer
	flusher http.Flusher
}

func (s *httpServerDuplexStream) Read(p []byte) (int, error) { return s.r.Read(p) }
func (s *httpServerDuplexStream) Write(p []byte) (int, error) {
	n, err := s.w.Write(p)
	if n > 0 && s.flusher != nil {
		s.flusher.Flush()
	}
	return n, err
}

// Close avoids calling `r.Body.Close()` concurrently with `r.Body.Read()` on HTTP/2 server streams;
// returning from `serveInternalInboundStream` closes the HTTP/2 stream cleanly per `net/http` contract.
func (s *httpServerDuplexStream) Close() error { return nil }
