// Compile separately with tailscale.com v1.106.8. The control service, DERP,
// STUN and tsnet server all run in the isolated peer network.
package tailnet

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"
)

func TestWorldTailnet(t *testing.T) {
	if os.Getenv("WORLD_TEST_NETNS") != "1" {
		t.Skip("requires an isolated peer network")
	}
	netns.SetEnabled(false)
	const host = "10.77.83.2"
	ln, err := net.Listen("tcp", host+":24442")
	if err != nil {
		t.Fatal(err)
	}
	control := &testcontrol.Server{
		DERPMap:   integration.RunDERPAndSTUN(t, logger.Discard, host),
		DNSConfig: &tailcfg.DNSConfig{Proxied: true}, MagicDNSDomain: "test.local", Logf: logger.Discard,
	}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	control.HTTPTestServer.Listener.Close()
	control.HTTPTestServer.Listener = ln
	control.HTTPTestServer.Start()
	defer control.HTTPTestServer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	peer := &tsnet.Server{Hostname: "echo", Dir: t.TempDir(), ControlURL: control.HTTPTestServer.URL, Ephemeral: true, Logf: logger.Discard}
	defer peer.Close()
	if _, err := peer.Up(ctx); err != nil {
		t.Fatal(err)
	}
	ip, _ := peer.TailscaleIPs()
	for _, port := range []string{":25444", ":25445"} {
		l, err := peer.Listen("tcp", ip.String()+port)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					if port == ":25445" {
						io.WriteString(c, "220 world ready\r\n")
					}
					io.Copy(c, c)
				}(c)
			}
		}()
	}
	pc, err := peer.ListenPacket("udp", ip.String()+":25444")
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println("ready", ip)
	b := make([]byte, 65535)
	for {
		n, from, err := pc.ReadFrom(b)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pc.WriteTo(b[:n], from); err != nil {
			t.Fatal(err)
		}
	}
}
