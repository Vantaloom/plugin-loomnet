package portmap

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestGatewayURLMustBeTheGateway(t *testing.T) {
	gw := net.IPv4(192, 168, 1, 1)
	for _, bad := range []string{"http://192.168.1.99:8080/igd.xml", "https://192.168.1.1/igd.xml", "http://admin:pass@192.168.1.1/igd.xml"} {
		if _, err := ValidateGatewayURL(bad, gw); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, err := ValidateGatewayURL("http://192.168.1.1:49152/rootDesc.xml", gw); err != nil {
		t.Error(err)
	}
}

func fakeRouter(t *testing.T, answer func(packet []byte) []byte) string {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if reply := answer(buf[:n]); reply != nil {
				_, _ = conn.WriteToUDP(reply, from)
			}
		}
	}()
	return conn.LocalAddr().String()
}

func TestPCPMapsAndDeletesWithTheSameNonce(t *testing.T) {
	for _, protocol := range []Protocol{UDP, TCP} {
		var nonces, kinds []string
		deleted := make(chan struct{}, 1)
		addr := fakeRouter(t, func(p []byte) []byte {
			if len(p) < 60 || p[0] != 2 || p[1] != 1 {
				return nil
			}
			nonces = append(nonces, string(p[24:36]))
			kinds = append(kinds, Protocol(p[36]).String())
			resp := make([]byte, 60)
			copy(resp, p)
			resp[1], resp[3] = 0x81, 0
			binary.BigEndian.PutUint16(resp[42:44], 54321)
			copy(resp[56:60], net.IPv4(203, 0, 113, 42).To4())
			if binary.BigEndian.Uint32(p[4:8]) == 0 {
				deleted <- struct{}{}
			}
			return resp
		})
		pm := New(Options{Protocol: protocol, OverrideGatewayAddr: addr})
		st := pm.AcquireOrRenew(t.Context(), 8443, 443)
		if !st.Active || st.Protocol != "PCP" || st.ExternalIP != "203.0.113.42" || st.ExternalPort != 54321 {
			t.Fatalf("%s: %+v", protocol, st)
		}
		pm.AcquireOrRenew(t.Context(), 8443, 443)
		pm.Release()
		select {
		case <-deleted:
		case <-time.After(2 * time.Second):
			t.Fatal("the mapping was not deleted")
		}
		if len(nonces) != 3 || nonces[0] != nonces[1] || nonces[0] != nonces[2] || kinds[0] != protocol.String() {
			t.Fatalf("%s: %d requests as %v, same nonce %v", protocol, len(nonces), kinds, nonces[0] == nonces[len(nonces)-1])
		}
	}
}

func TestNATPMPMapsTCP(t *testing.T) {
	addr := fakeRouter(t, func(p []byte) []byte {
		switch {
		case len(p) == 2:
			return append([]byte{0, 128, 0, 0, 0, 0, 0, 1}, 203, 0, 113, 7)
		case len(p) == 12 && p[1] == 2 && binary.BigEndian.Uint16(p[4:6]) == 8443 && binary.BigEndian.Uint16(p[6:8]) == 443:
			return []byte{0, 130, 0, 0, 0, 0, 0, 1, p[4], p[5], p[6], p[7], 0, 0, 1, 44}
		}
		return nil // 也不懂 PCP
	})
	st := New(Options{Protocol: TCP, OverrideGatewayAddr: addr}).AcquireOrRenew(t.Context(), 8443, 443)
	if !st.Active || st.Protocol != "NAT-PMP" || st.ExternalPort != 443 {
		t.Fatalf("%+v", st)
	}
}

func TestUPnPMapsTCP(t *testing.T) {
	var actions []string
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, `<root><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl</controlURL></service></serviceList></device></root>`)
			return
		}
		body, _ := io.ReadAll(r.Body)
		_, action, _ := strings.Cut(r.Header.Get("SOAPAction"), "#")
		actions = append(actions, strings.Trim(action, `"`)+" "+extractXMLTag(string(body), "NewExternalPort")+extractXMLTag(string(body), "NewProtocol")+extractXMLTag(string(body), "NewInternalPort"))
		_, _ = io.WriteString(w, `<NewExternalIPAddress>203.0.113.9</NewExternalIPAddress>`)
	}))
	defer web.Close()
	ssdp := fakeRouter(t, func([]byte) []byte { return fmt.Appendf(nil, "HTTP/1.1 200 OK\r\nLOCATION: %s/d.xml\r\n\r\n", web.URL) })
	silent := fakeRouter(t, func([]byte) []byte { return nil })

	pm := New(Options{Protocol: TCP, OverrideGatewayAddr: silent, OverrideSSDPAddr: ssdp})
	st := pm.AcquireOrRenew(t.Context(), 8443, 443)
	if !st.Active || st.Protocol != "UPnP-IGD" || st.ExternalPort != 443 {
		t.Fatalf("%+v", st)
	}
	pm.Release()
	if want := "AddPortMapping 443TCP8443|GetExternalIPAddress |DeletePortMapping 443TCP"; strings.Join(actions, "|") != want {
		t.Fatalf("%v", actions)
	}
}

func TestAFailedRenewalKeepsTheLease(t *testing.T) {
	var offline atomic.Bool
	addr := fakeRouter(t, func(p []byte) []byte {
		if offline.Load() || len(p) < 60 {
			return nil
		}
		resp := append([]byte(nil), p...)
		resp[1], resp[3] = 0x81, 0
		copy(resp[56:60], net.IPv4(203, 0, 113, 42).To4())
		return resp
	})
	pm := New(Options{Protocol: TCP, OverrideGatewayAddr: addr, OverrideSSDPAddr: "127.0.0.1:9"})
	pm.AcquireOrRenew(t.Context(), 443, 443)
	offline.Store(true)
	if st := pm.AcquireOrRenew(t.Context(), 443, 443); !st.Active || st.LastError == "" {
		t.Fatalf("%+v", st)
	}
}
