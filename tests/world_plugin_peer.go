// Build with the pinned native module and run only in the last test namespace.
// Terminate the selected carrier and relay each stream to a loopback SS peer.
package main

import (
	"fmt"
	"github.com/metacubex/http"
	"io"
	"net"
	"os"
	"time"

	"github.com/metacubex/mihomo/transport/kcptun"
	obfs "github.com/metacubex/mihomo/transport/simple-obfs"
	"github.com/metacubex/mihomo/transport/vmess"
	"github.com/metacubex/smux"
)

func relay(stream net.Conn) {
	defer stream.Close()
	dst, err := net.DialTimeout("tcp", os.Args[3], 2*time.Second)
	if err != nil {
		return
	}
	defer dst.Close()
	go func() { _, _ = io.Copy(dst, stream); _ = dst.Close() }()
	_, _ = io.Copy(stream, dst)
}

func main() {
	mode, addr := os.Args[1], os.Args[2]
	switch mode {
	case "kcp":
		socket, err := net.ListenPacket("udp", addr)
		if err != nil {
			panic(err)
		}
		peer := kcptun.NewServer(kcptun.Config{Key: "world-local-test", Crypt: "aes-128-gcm", Mode: "fast2", MTU: 1200, DataShard: 8, ParityShard: 2, NoComp: true, SmuxVer: 2})
		panic(peer.Serve(socket, relay))
	case "obfs":
		listener, err := net.Listen("tcp", addr)
		if err != nil {
			panic(err)
		}
		for {
			c, err := listener.Accept()
			if err != nil {
				panic(err)
			}
			go relay(obfs.NewHTTPObfsServer(c))
		}
	}
	srv := http.Server{Addr: addr, ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/transit" || r.Header.Get("X-World") != "checked" || (mode == "upgrade" || mode == "fast") != vmess.IsV2rayHttpUpdate(r) {
			http.Error(w, "unexpected carrier", 400)
			return
		}
		c, err := vmess.StreamUpgradedWebsocketConn(w, r)
		if err != nil {
			fmt.Println(err)
			return
		}
		defer c.Close()
		if mode == "mws" {
			session, err := smux.Server(c, smux.DefaultConfig())
			if err != nil {
				return
			}
			defer session.Close()
			for {
				stream, err := session.AcceptStream()
				if err != nil {
					return
				}
				go relay(stream)
			}
		}
		relay(c)
	})}
	if mode == "wss" || mode == "mws" {
		panic(srv.ListenAndServeTLS("server.pem", "server.key"))
	}
	panic(srv.ListenAndServe())
}
