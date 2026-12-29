// HTTP/3 CONNECT-IP fixture. Run only in the isolated server namespace.
package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"github.com/metacubex/connect-ip-go"
	"github.com/metacubex/http"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/tls"
	"golang.org/x/sys/unix"
	"net"
	"net/netip"
	"os"
	"os/exec"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	address := net.UDPAddr{IP: net.ParseIP("10.77.83.2"), Port: 24443}
	sock, err := net.ListenUDP("udp4", &address)
	must(err)
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	must(err)
	req, err := unix.NewIfreq("worldtest0")
	must(err)
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	must(unix.IoctlIfreq(fd, unix.TUNSETIFF, req))
	must(unix.SetNonblock(fd, true))
	file := os.NewFile(uintptr(fd), "worldtest0")
	defer file.Close()
	must(exec.Command("ip", "addr", "add", "10.77.99.1/30", "dev", "worldtest0").Run())
	must(exec.Command("ip", "link", "set", "dev", "worldtest0", "mtu", "1280", "up").Run())
	cert, err := tls.LoadX509KeyPair("server.pem", "server.key")
	must(err)
	key, err := os.ReadFile("masque-client.pub")
	must(err)
	config := &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert,
		VerifyConnection: func(c tls.ConnectionState) error {
			pub, err := x509.MarshalPKIXPublicKey(c.PeerCertificates[0].PublicKey)
			if err != nil || !bytes.Equal(pub, key) {
				return fmt.Errorf("fixture client identity")
			}
			return nil
		}}
	service := http3.Server{EnableDatagrams: true, TLSConfig: config}
	service.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Println("fixture", r.Method, r.Proto)
		if r.Method != "CONNECT" || r.Proto != "cf-connect-ip" {
			w.WriteHeader(400)
			return
		}
		conn, err := new(connectip.Proxy).Proxy(w, nil)
		must(err)
		defer conn.Close()
		remote := netip.MustParseAddr("192.0.2.77")
		must(conn.AdvertiseRoute(context.Background(), []connectip.IPRoute{{StartIP: remote, EndIP: remote}}))
		go func() {
			buf := make([]byte, 65535)
			for {
				n, err := file.Read(buf)
				if err != nil {
					return
				}
				if _, err = conn.WritePacket(buf[:n]); err != nil {
					fmt.Println("send", err)
					return
				}
			}
		}()
		for {
			p, err := conn.ReadPacket()
			if err != nil {
				return
			}
			if len(p) < 20 || p[0]>>4 != 4 || !net.IP(p[12:16]).Equal(net.ParseIP("10.77.99.2")) ||
				!net.IP(p[16:20]).Equal(net.ParseIP("192.0.2.77")) {
				continue
			}
			if _, err = file.Write(p); err != nil {
				return
			}
		}
	})
	must(service.Serve(sock))
}
