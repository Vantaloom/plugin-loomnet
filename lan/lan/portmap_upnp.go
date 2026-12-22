package lan

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ValidateGatewayURL strictly enforces `fastp2p`'s anti-SSRF invariant:
// `rawURL` MUST be plain `http://`, contain zero userinfo, and resolve to the exact LAN `gatewayIPv4` literal!
func ValidateGatewayURL(rawURL string, gatewayIPv4 net.IP) (*url.URL, error) {
	gw4 := gatewayIPv4.To4()
	if gw4 == nil {
		return nil, errors.New("invalid gateway ipv4")
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(u.Scheme, "http") {
		return nil, errors.New("upnp ssrf guard: non-http scheme rejected")
	}
	if u.User != nil {
		return nil, errors.New("upnp ssrf guard: url userinfo rejected")
	}
	hostIP := net.ParseIP(u.Hostname()).To4()
	if hostIP == nil || !hostIP.Equal(gw4) {
		return nil, fmt.Errorf("upnp ssrf guard: url host %q does not match gateway %s", u.Hostname(), gw4.String())
	}
	return u, nil
}

// newPinnedGatewayHTTPClient constructs an SSRF-immune HTTP client that refuses 30x redirects
// and pins TCP dials strictly to `gatewayIPv4`.
func newPinnedGatewayHTTPClient(gatewayIPv4 net.IP) *http.Client {
	gw4 := append(net.IP(nil), gatewayIPv4.To4()...)
	var dialer net.Dialer
	return &http.Client{
		Timeout: 2500 * time.Millisecond,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				ip := net.ParseIP(host).To4()
				if ip == nil || !ip.Equal(gw4) {
					return nil, fmt.Errorf("upnp ssrf dial guard: %s != gateway %s", host, gw4.String())
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(gw4.String(), port))
			},
		},
	}
}

type upnpRootXML struct {
	Services []struct {
		ServiceType string `xml:"serviceType"`
		ControlURL  string `xml:"controlURL"`
	} `xml:"device>deviceList>device>deviceList>device>serviceList>service"`
	DirectServices []struct {
		ServiceType string `xml:"serviceType"`
		ControlURL  string `xml:"controlURL"`
	} `xml:"device>serviceList>service"`
}

func (pm *PortMapper) tryUPnPIGDMap(ctx context.Context, ssdpAddr string, gwIP, localIP net.IP, internalPort uint16, leaseSec uint32) (PortMappingState, error) {
	raddr, err := net.ResolveUDPAddr("udp4", ssdpAddr)
	if err != nil {
		return PortMappingState{}, err
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return PortMappingState{}, err
	}
	defer conn.Close()

	msearch := "M-SEARCH * HTTP/1.1\r\n" +
		"HOST: 239.255.255.250:1900\r\n" +
		"MAN: \"ssdp:discover\"\r\n" +
		"MX: 1\r\n" +
		"ST: urn:schemas-upnp-org:service:WANIPConnection:1\r\n\r\n"
	_, _ = conn.WriteToUDP([]byte(msearch), raddr)

	_ = conn.SetReadDeadline(time.Now().Add(1100 * time.Millisecond))
	var locURL *url.URL
	buf := make([]byte, 2048)
	for {
		n, src, rErr := conn.ReadFromUDP(buf)
		if rErr != nil {
			break
		}
		if src == nil || !src.IP.To4().Equal(gwIP.To4()) {
			continue
		}
		loc := extractSSDPHeader(string(buf[:n]), "location")
		if u, vErr := ValidateGatewayURL(loc, gwIP); vErr == nil {
			locURL = u
			break
		}
	}
	if locURL == nil {
		return PortMappingState{}, errors.New("upnp-igd gateway not discovered")
	}

	hc := newPinnedGatewayHTTPClient(gwIP)
	descReq, err := http.NewRequestWithContext(ctx, http.MethodGet, locURL.String(), nil)
	if err != nil {
		return PortMappingState{}, err
	}
	descResp, err := hc.Do(descReq)
	if err != nil {
		return PortMappingState{}, err
	}
	xmlBytes, _ := io.ReadAll(io.LimitReader(descResp.Body, maxUPnPXMLBytes))
	_ = descResp.Body.Close()
	if descResp.StatusCode < 200 || descResp.StatusCode >= 300 {
		return PortMappingState{}, fmt.Errorf("upnp description HTTP %d", descResp.StatusCode)
	}

	var doc upnpRootXML
	if err := xml.Unmarshal(xmlBytes, &doc); err != nil {
		return PortMappingState{}, err
	}
	var serviceURN, rawCtrl string
	allSvcs := append(doc.Services, doc.DirectServices...)
	for _, svc := range allSvcs {
		if strings.Contains(svc.ServiceType, "WANIPConnection:") || strings.Contains(svc.ServiceType, "WANPPPConnection:") {
			serviceURN = strings.TrimSpace(svc.ServiceType)
			rawCtrl = strings.TrimSpace(svc.ControlURL)
			break
		}
	}
	if serviceURN == "" || rawCtrl == "" {
		return PortMappingState{}, errors.New("upnp-igd WANIPConnection service missing")
	}
	resolvedCtrl, err := locURL.Parse(rawCtrl)
	if err != nil {
		return PortMappingState{}, err
	}
	if _, err := ValidateGatewayURL(resolvedCtrl.String(), gwIP); err != nil {
		return PortMappingState{}, err
	}

	addBody := fmt.Sprintf(
		`<u:AddPortMapping xmlns:u="%s"><NewRemoteHost></NewRemoteHost><NewExternalPort>%d</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>%d</NewInternalPort><NewInternalClient>%s</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>Vantaloom-LoomNet</NewPortMappingDescription><NewLeaseDuration>%d</NewLeaseDuration></u:AddPortMapping>`,
		serviceURN, internalPort, internalPort, localIP.To4().String(), leaseSec,
	)
	if _, err := soapCallPinned(ctx, hc, resolvedCtrl.String(), serviceURN, "AddPortMapping", addBody); err != nil {
		return PortMappingState{}, err
	}

	ipXml, err := soapCallPinned(ctx, hc, resolvedCtrl.String(), serviceURN, "GetExternalIPAddress", fmt.Sprintf(`<u:GetExternalIPAddress xmlns:u="%s"></u:GetExternalIPAddress>`, serviceURN))
	extIP := extractXMLTag(ipXml, "NewExternalIPAddress")
	if err != nil || net.ParseIP(extIP) == nil {
		return PortMappingState{}, errors.New("upnp-igd failed to verify external ip")
	}

	return PortMappingState{
		Active:             true,
		Protocol:           "UPnP-IGD",
		ExternalIP:         extIP,
		ExternalPort:       uint32(internalPort),
		LeaseExpiresUnixMs: time.Now().Add(time.Duration(leaseSec) * time.Second).UnixMilli(),
		upnpControlURL:     resolvedCtrl.String(),
		upnpServiceURN:     serviceURN,
	}, nil
}

func (pm *PortMapper) upnpDeletePortMapping(ctx context.Context, gwIP net.IP, ctrlURL, serviceURN string, extPort uint16) error {
	if _, err := ValidateGatewayURL(ctrlURL, gwIP); err != nil {
		return err
	}
	body := fmt.Sprintf(
		`<u:DeletePortMapping xmlns:u="%s"><NewRemoteHost></NewRemoteHost><NewExternalPort>%d</NewExternalPort><NewProtocol>UDP</NewProtocol></u:DeletePortMapping>`,
		serviceURN, extPort,
	)
	_, err := soapCallPinned(ctx, newPinnedGatewayHTTPClient(gwIP), ctrlURL, serviceURN, "DeletePortMapping", body)
	return err
}

func soapCallPinned(ctx context.Context, hc *http.Client, ctrlURL, serviceURN, action, innerBody string) (string, error) {
	envelope := `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>` + innerBody + `</s:Body></s:Envelope>`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ctrlURL, strings.NewReader(envelope))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "text/xml; charset=\"utf-8\"")
	req.Header.Set("SOAPAction", fmt.Sprintf(`"%s#%s"`, serviceURN, action))
	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxUPnPXMLBytes))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("upnp soap %s status %d", action, resp.StatusCode)
	}
	return string(b), nil
}

func extractSSDPHeader(pkt, keyLower string) string {
	for _, line := range strings.Split(pkt, "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), keyLower) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func extractXMLTag(xmlStr, tag string) string {
	_, after, ok := strings.Cut(xmlStr, "<"+tag+">")
	if !ok {
		return ""
	}
	val, _, ok := strings.Cut(after, "</"+tag+">")
	if !ok {
		return ""
	}
	return strings.TrimSpace(val)
}
