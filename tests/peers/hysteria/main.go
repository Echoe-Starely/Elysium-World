// Isolated interoperability peer. Build against github.com/apernet/hysteria/core/v2.
// The listener and source addresses exist only in world_protocol_interop.py's netns.
package main

import (
	"crypto/tls"
	"encoding/json"
	"net"
	"os"
	"time"

	"github.com/apernet/hysteria/core/v2/server"
)

type auth string

func (a auth) Authenticate(addr net.Addr, token string, tx uint64) (bool, string) {
	return token == string(a), "test"
}

var ip = net.ParseIP("10.77.83.2")

type outbound struct{}

func (outbound) TCP(_ *server.RequestInfo, dst string) (net.Conn, error) {
	d := net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: ip}}
	return d.Dial("tcp4", dst)
}
func (outbound) CheckUDP(_ *server.RequestInfo, _ string) error { return nil }

type packet struct{ *net.UDPConn }

func (outbound) UDP(_ *server.RequestInfo, _ string) (server.UDPConn, error) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip})
	if err != nil {
		return nil, err
	}
	return packet{c}, nil
}
func (c packet) ReadFrom(b []byte) (int, string, error) {
	n, addr, err := c.ReadFromUDP(b)
	if err != nil {
		return n, "", err
	}
	return n, addr.String(), nil
}
func (c packet) WriteTo(b []byte, addr string) (int, error) {
	dst, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return 0, err
	}
	return c.WriteToUDP(b, dst)
}

func main() {
	var fixture struct {
		Inbounds []struct {
			Users []struct{ Password string }
			MaxRx uint64 `json:"down_mbps"`
		}
	}
	in, err := os.ReadFile("ref.json")
	if err != nil || json.Unmarshal(in, &fixture) != nil {
		panic("invalid fixture")
	}
	cfg := fixture.Inbounds[0]
	if len(cfg.Users) != 1 || cfg.Users[0].Password == "" {
		panic("missing test user")
	}
	cert, err := tls.LoadX509KeyPair("server.pem", "server.key")
	if err != nil {
		panic(err)
	}
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip, Port: 24443})
	if err != nil {
		panic(err)
	}
	defer c.Close()
	s, err := server.NewServer(&server.Config{
		Conn: c, Authenticator: auth(cfg.Users[0].Password), Outbound: outbound{},
		TLSConfig:       server.TLSConfig{Certificates: []tls.Certificate{cert}},
		BandwidthConfig: server.BandwidthConfig{MaxRx: cfg.MaxRx * 125000, MaxTx: 6250000},
	})
	if err != nil {
		panic(err)
	}
	if err := s.Serve(); err != nil {
		panic(err)
	}
}
