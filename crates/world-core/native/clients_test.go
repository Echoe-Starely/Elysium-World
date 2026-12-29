package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

func TestSocksTLSRetainsOriginalNameAtPinnedEndpoint(t *testing.T) {
	hello := make(chan string, 1)
	s := httptest.NewUnstartedServer(nil)
	s.TLS = &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		hello <- h.ServerName
		return nil, invalid // Only the ClientHello is needed.
	}}
	s.StartTLS()
	defer s.Close()
	addr := s.Listener.Addr().(*net.TCPAddr)
	raw := fmt.Sprintf(`{"type":"socks5","name":"node","server":"socks.test","port":%d,"tls":true}`, addr.Port)
	build, _, err := plan([]byte(raw), addr.IP.String())
	if err != nil {
		t.Fatal(err)
	}
	client, err := build()
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, _ = client.DialContext(ctx, &C.Metadata{Host: "echo.test", DstPort: 80})
	select {
	case name := <-hello:
		if name != "socks.test" {
			t.Fatalf("unexpected SNI %q", name)
		}
	case <-ctx.Done():
		t.Fatal("no handshake on pinned endpoint")
	}
}

func TestPlanRejectsUnknownAndUnsafeOptions(t *testing.T) {
	const base = `{"type":"gost-relay","name":"test","server":"peer.test","port":443,"username":"user","password":"test",`
	if f, udp, err := plan([]byte(base+`"udp":true,"ws-opts":{"path":"/test"}}`), "192.0.2.42"); err != nil || f == nil || !udp {
		t.Fatalf("decode known client options: %v", err)
	}
	for _, extra := range []string{
		`"ws-opts":{"path":"/","unknown":true}`,
		`"dialer-proxy":"unknown"`,
		`"smux":{"enabled":true,"unknown":0}`,
		`"tls":"true"`,
		`"unknown":0`,
	} {
		if _, _, err := plan([]byte(base+extra+"}"), ""); err == nil {
			t.Errorf("accepted %s", extra)
		}
	}
	if _, _, err := plan([]byte(base+`"udp":true}`), "unresolved.test"); err == nil {
		t.Error("expected a resolved IP address")
	}
}

func TestDynamicPluginSchema(t *testing.T) {
	const base = `{"type":"ss","name":"test","server":"peer.test","port":443,"cipher":"aes-128-gcm","password":"test",`
	for _, extra := range []string{
		`"plugin":"simple-obfs","plugin-opts":{"mode":"tls"}`,
		`"plugin":"kcptun","plugin-opts":{"mode":"fast3","conn":"3","crypt":"aes-128-gcm","nocomp":true}`,
		`"plugin":"gost-plugin","plugin-opts":{"mode":"websocket","mux":true,"headers":{"X-Test":"1"}}`,
		`"plugin":"v2ray-plugin","plugin-opts":{"mode":"ws","tls":true,"ech-opts":{"enable":false}}`,
		`"plugin":"shadow-tls","plugin-opts":{"host":"local.test","version":3,"password":"test","alpn":["h2"]}`,
		`"plugin":"restls","plugin-opts":{"host":"local.test","version-hint":"tls13","password":"test"}`,
		`"plugin":"jls","plugin-opts":{"host":"local.test","username":"user","password":"test"}`,
	} {
		if _, _, err := plan([]byte(base+extra+"}"), ""); err != nil {
			t.Errorf("failed to decode %s", extra)
		}
	}
	for _, extra := range []string{
		`"plugin":"external","plugin-opts":{}`,
		`"plugin-opts":{"mode":"http"}`,
		`"plugin":"obfs","plugin-opts":{"mode":"tls","command":"ignored"}`,
		`"plugin":"kcptun","plugin-opts":{"crypt":"unknown"}`,
		`"plugin":"kcptun","plugin-opts":{"mtu":1.5}`,
		`"plugin":"kcptun","plugin-opts":{"conn":-1}`,
		`"plugin":"v2ray-plugin","plugin-opts":{"tls":false,"fingerprint":"ignored"}`,
		`"plugin":"v2ray-plugin","plugin-opts":{"tls":true,"ech-opts":{"wrong":true}}`,
		`"plugin":"gost-plugin","plugin-opts":{"mux":"true"}`,
		`"plugin":"gost-plugin","plugin-opts":{"v2ray-http-upgrade":true}`,
		`"plugin":"shadow-tls","plugin-opts":{"version":4,"host":"local.test","password":"test"}`,
		`"plugin":"shadow-tls","plugin-opts":{"version":3,"host":"local.test","alpn":[1]}`,
		`"plugin":"jls","plugin-opts":{"username":"user","password":"test"}`,
	} {
		if _, _, err := plan([]byte(base+extra+"}"), ""); err == nil {
			t.Errorf("unexpected acceptance: %s", extra)
		}
	}
}

func TestMeshStateMustBeRelative(t *testing.T) {
	for _, dir := range []string{"/tmp/test", "..", "a/../../b", ".", ""} {
		raw := `{"type":"tailscale","name":"test","state-dir":"` + dir + `"}`
		if _, _, err := plan([]byte(raw), ""); err == nil {
			t.Errorf("accepted %q", dir)
		}
	}
}
