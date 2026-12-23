package service

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"vantaloom.dev/plugins/loomnet/reason"
	"vantaloom.dev/sdk/go/transport"
)

// approvedHeader 告诉公网插件有几台批准过的设备，没有时先不发布。public 包里有同名的一份。
const approvedHeader = "X-Vantaloom-Loomnet-Approved"

// servePublicDirectory 替公网插件签名并转给 Hub。哪些设备能连由批准过的连线决定，插件自己不能指定。
func (h *Handler) servePublicDirectory(w http.ResponseWriter, r *http.Request) {
	fail := func(status int, code reason.Code, detail string) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": detail, "code": string(code)})
	}
	if r.Method != http.MethodPost || r.Header.Get(transport.CallerPluginHeader) != "builtin.loomnet-public" || r.Header.Get("X-Vantaloom-Remote-Forward") == "1" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var cmd map[string]json.RawMessage
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&cmd) != nil || cmd == nil {
		fail(http.StatusBadRequest, "", "invalid request")
		return
	}
	cur, _ := h.store.Get()
	if cur.HubMachineID == "" {
		h.hubMu.RLock()
		signedIn := h.hubLoggedIn
		h.hubMu.RUnlock()
		if !signedIn {
			fail(http.StatusUnauthorized, reason.SignedOut, "")
			return
		}
		fail(http.StatusServiceUnavailable, reason.HubUnreachable, "这台电脑还没有登记到 Hub")
		return
	}
	var action string
	var relay bool
	_ = json.Unmarshal(cmd["Action"], &action)
	_ = json.Unmarshal(cmd["Relay"], &relay)
	approved := h.approvedDevices(cur.HubMachineID, relay)
	delete(cmd, "Allowed")
	if action == "sync" || action == "test" || action == "publish" {
		cmd["Allowed"], _ = json.Marshal(approved)
	}
	cmd["Machine"], _ = json.Marshal(cur.HubMachineID)
	cmd["Stamp"], _ = json.Marshal(time.Now().UnixMilli())
	payload, err := json.Marshal(cmd)
	if err != nil {
		fail(http.StatusBadRequest, "", err.Error())
		return
	}
	sig := ed25519.Sign(h.identity.PrivateKey, append([]byte("loomnet-public-v1\n"), payload...))
	code, data, err := h.callHubViaAccountProxy(r.Context(), http.MethodPost, "/api/machines/public", map[string]any{"Payload": payload, "Key": hex.EncodeToString(h.identity.PublicKey), "Signature": sig})
	if err != nil {
		fail(http.StatusBadGateway, reason.HubUnreachable, err.Error())
		return
	}
	w.Header().Set(approvedHeader, strconv.Itoa(len(approved)))
	w.WriteHeader(code)
	_, _ = w.Write(data)
}
