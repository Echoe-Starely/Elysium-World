// Standalone peers for the disposable network in world_extended_interop.py.
// Only the two fixed echo services may be reached. No shell or general relay.
package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"

	"golang.org/x/crypto/ssh"
)

var cfg struct {
	Type, Username, Password string
	TLS                      bool
}

const echoIP = "192.0.2.77"

func origin(proto string, port uint32) net.Conn {
	if port != 25444 && (proto != "tcp" || port != 25445) {
		return nil
	}
	c, _ := net.DialTimeout(proto, fmt.Sprintf("%s:%d", echoIP, port), 2*time.Second)
	return c
}

func bridge(c io.ReadWriteCloser, remote net.Conn) {
	defer c.Close()
	defer remote.Close()
	go io.Copy(remote, c)
	io.Copy(c, remote)
}

func serveHTTP(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	reader := bufio.NewReader(c)
	req, err := http.ReadRequest(reader)
	if err != nil || req.Method != "CONNECT" || req.Header.Get("X-World-Test") != "validated" {
		return
	}
	req.Header.Set("Authorization", req.Header.Get("Proxy-Authorization"))
	user, pass, ok := req.BasicAuth()
	if !ok || user != cfg.Username || pass != cfg.Password {
		return
	}
	dst, err := netip.ParseAddrPort(req.Host)
	if err != nil || dst.Addr().String() != echoIP {
		return
	}
	remote := origin("tcp", uint32(dst.Port()))
	if remote == nil {
		return
	}
	defer remote.Close()
	io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
	go io.Copy(remote, reader)
	io.Copy(c, remote)
}

func serveSocksTLS(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	var header [2]byte
	if _, err := io.ReadFull(c, header[:]); err != nil || header[0] != 5 {
		return
	}
	methods := make([]byte, header[1])
	if _, err := io.ReadFull(c, methods); err != nil || !bytes.Contains(methods, []byte{2}) {
		return
	}
	c.Write([]byte{5, 2})
	want := fmt.Sprintf("\x01%c%s%c%s", len(cfg.Username), cfg.Username, len(cfg.Password), cfg.Password)
	auth := make([]byte, len(want))
	if _, err := io.ReadFull(c, auth); err != nil || string(auth) != want {
		return
	}
	c.Write([]byte{1, 0})
	var req [10]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || !bytes.Equal(req[:4], []byte{5, 1, 0, 1}) ||
		net.IP(req[4:8]).String() != echoIP {
		return
	}
	remote := origin("tcp", uint32(binary.BigEndian.Uint16(req[8:])))
	if remote == nil {
		return
	}
	c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	bridge(c, remote)
}

func serveSSH(c net.Conn, config *ssh.ServerConfig) {
	defer c.Close()
	server, channels, reqs, err := ssh.NewServerConn(c, config)
	if err != nil {
		return
	}
	defer server.Close()
	go ssh.DiscardRequests(reqs)
	for ch := range channels {
		var d struct {
			Host       string
			Port       uint32
			Source     string
			SourcePort uint32
		}
		if ch.ChannelType() != "direct-tcpip" || ssh.Unmarshal(ch.ExtraData(), &d) != nil || d.Host != echoIP {
			ch.Reject(ssh.Prohibited, "fixture")
			continue
		}
		remote := origin("tcp", d.Port)
		if remote == nil {
			ch.Reject(ssh.Prohibited, "fixture")
			continue
		}
		pipe, requests, err := ch.Accept()
		if err != nil {
			remote.Close()
			continue
		}
		go ssh.DiscardRequests(requests)
		go bridge(pipe, remote)
	}
}

func serveRelay(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	var head [4]byte
	if _, err := io.ReadFull(c, head[:]); err != nil || head[0] != 1 || head[1]&127 != 1 {
		return
	}
	buf := make([]byte, binary.BigEndian.Uint16(head[2:]))
	if _, err := io.ReadFull(c, buf); err != nil {
		return
	}
	fields := map[byte][]byte{}
	for len(buf) >= 3 {
		n := int(binary.BigEndian.Uint16(buf[1:]))
		if len(buf) < n+3 {
			return
		}
		fields[buf[0]] = buf[3 : 3+n]
		buf = buf[3+n:]
	}
	a := fields[2]
	auth := fmt.Sprintf("%c%s%c%s", len(cfg.Username), cfg.Username, len(cfg.Password), cfg.Password)
	if string(fields[1]) != auth || len(a) != 7 || a[0] != 1 || net.IP(a[1:5]).String() != echoIP {
		return
	}
	network := "tcp"
	if head[1]&128 != 0 {
		network = "udp"
	}
	remote := origin(network, uint32(binary.BigEndian.Uint16(a[5:])))
	if remote == nil {
		return
	}
	defer remote.Close()
	c.Write([]byte{1, 0, 0, 0})
	if network == "tcp" {
		bridge(c, remote)
		return
	}
	frame := make([]byte, 65537)
	for {
		if _, err := io.ReadFull(c, frame[:2]); err != nil {
			return
		}
		data := frame[2 : 2+int(binary.BigEndian.Uint16(frame[:2]))]
		if _, err := io.ReadFull(c, data); err != nil {
			return
		}
		remote.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := remote.Write(data); err != nil {
			return
		}
		n, err := remote.Read(frame[2:])
		if err != nil {
			return
		}
		binary.BigEndian.PutUint16(frame, uint16(n))
		if _, err := c.Write(frame[:n+2]); err != nil {
			return
		}
	}
}

func main() {
	if len(os.Args) != 2 || os.Args[1] != "10.77.83.2:24443" {
		panic("requires isolated test network")
	}
	b, err := os.ReadFile("inbound.json")
	if err != nil || json.Unmarshal(b, &cfg) != nil || cfg.Password == "" {
		panic("fixture credentials required")
	}
	l, err := net.Listen("tcp", os.Args[1])
	if err != nil {
		panic(err)
	}
	if cfg.TLS {
		cert, err := tls.LoadX509KeyPair("server.pem", "server.key")
		if err != nil {
			panic(err)
		}
		l = tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{cert}})
	}
	serve := serveRelay
	if cfg.Type == "socks5" && cfg.TLS {
		serve = serveSocksTLS
	}
	if cfg.Type == "http" {
		serve = serveHTTP
	}
	if cfg.Type == "ssh" {
		server := &ssh.ServerConfig{PasswordCallback: func(meta ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if meta.User() == cfg.Username && string(pass) == cfg.Password {
				return nil, nil
			}
			return nil, errors.New("fixture credentials required")
		}}
		key, err := os.ReadFile("ssh-ed25519")
		if err != nil {
			panic(err)
		}
		signer, err := ssh.ParsePrivateKey(key)
		if err != nil {
			panic(err)
		}
		server.AddHostKey(signer)
		serve = func(c net.Conn) { serveSSH(c, server) }
	}
	for {
		c, err := l.Accept()
		if err != nil {
			panic(err)
		}
		go serve(c)
	}
}
