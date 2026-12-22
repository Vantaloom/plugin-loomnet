package service

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"
	"vantaloom.dev/sdk/go/transport"
)

func (h *Handler) servePublicDirectory(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || r.Header.Get(transport.CallerPluginHeader) != "builtin.loomnet-public" || r.Header.Get("X-Vantaloom-Remote-Forward") == "1" {
		http.Error(w, "forbidden", 403)
		return
	}
	var cmd map[string]json.RawMessage
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&cmd) != nil || cmd == nil {
		http.Error(w, "invalid request", 400)
		return
	}
	cur, _ := h.store.Get()
	if cur.HubMachineID == "" {
		http.Error(w, "尚未注册到 Hub", 401)
		return
	}
	cmd["Machine"], _ = json.Marshal(cur.HubMachineID)
	cmd["Stamp"], _ = json.Marshal(time.Now().UnixMilli())
	payload, err := json.Marshal(cmd)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	sig := ed25519.Sign(h.identity.PrivateKey, append([]byte("loomnet-public-v1\n"), payload...))
	code, data, err := h.callHubViaAccountProxy(r.Context(), "POST", "/api/machines/public", map[string]any{"Payload": payload, "Key": hex.EncodeToString(h.identity.PublicKey), "Signature": sig})
	if err != nil {
		http.Error(w, err.Error(), 502)
		return
	}
	w.WriteHeader(code)
	w.Write(data)
}
