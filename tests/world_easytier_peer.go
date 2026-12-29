// An isolated EasyTier peer with only synthetic overlay echo services.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	corehost "github.com/easytier/easytier/easytier-go"
	"github.com/metacubex/mihomo/component/easytier"
	"io"
	"net"
	"os"
)

func check(e error) {
	if e != nil {
		panic(e)
	}
}
func main() {
	b, err := os.ReadFile("inbound.json")
	check(err)
	var cfg struct{ Secret string }
	check(json.Unmarshal(b, &cfg))
	if cfg.Secret == "" {
		panic("missing test secret")
	}
	ctx := context.Background()
	host, err := corehost.New(ctx, corehost.Options{})
	check(err)
	defer host.Close(ctx)
	c := easytier.Config{NetworkName: "world-fixture", NetworkSecret: cfg.Secret, Hostname: "server", IPv4: "192.0.2.77/24", Listeners: []string{"tcp://10.77.83.2:24443"}}
	raw, err := c.RenderTOML()
	check(err)
	instance, err := host.CreateInstanceTOML(ctx, "fixture", "", easytier.ApplyRequiredFlags(raw))
	check(err)
	check(instance.Start(ctx))
	go func() {
		for {
			if _, err := instance.ReceivePacket(ctx); err != nil {
				return
			}
		}
	}()
	for _, port := range []string{":25444", ":25445"} {
		listener, err := instance.Listen("tcp4", port)
		check(err)
		go func() {
			for {
				conn, err := listener.Accept()
				check(err)
				go func(c net.Conn) {
					defer c.Close()
					if port == ":25445" {
						io.WriteString(c, "220 world ready\r\n")
					}
					io.Copy(c, c)
				}(conn)
			}
		}()
	}
	udp, err := instance.ListenPacket("udp4", ":25444")
	check(err)
	fmt.Println("ready")
	buf := make([]byte, 65535)
	for {
		n, from, err := udp.ReadFrom(buf)
		check(err)
		_, err = udp.WriteTo(buf[:n], from)
		check(err)
	}
}
