package main

/*
#include <stdint.h>
#include <stdlib.h>
typedef int (*open_fn)(uint64_t, int, const char*, int);
static inline int world_open(uintptr_t entry, uint64_t id, int fd, char *address, int udp) {
    return ((open_fn)entry)(id, fd, address, udp);
}
*/
import "C"

import (
	"context"
	"encoding/binary"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
	"unsafe"
)

// Keep the rust-owned route opaque. os.NewFile and FileConn duplicate the
// local descriptor. The dispatch callback takes ownership of the remote one.
type chainDialer struct {
	id       uint64
	dispatch uintptr
	endpoint string
}

func (d *chainDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	addr, err := netip.ParseAddrPort(address)
	if err != nil || addr.Port() == 0 || addr.Addr().Zone() != "" {
		return nil, invalid
	}
	if d.endpoint != "" && addr.Addr().Unmap().String() != d.endpoint {
		return nil, invalid
	}
	var udp C.int
	switch network {
	case "udp", "udp4", "udp6":
		udp = 1
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, invalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fds[0]), "world-chain")
	defer file.Close()
	text := C.CString(address)
	defer C.free(unsafe.Pointer(text))
	if C.world_open(C.uintptr_t(d.dispatch), C.uint64_t(d.id), C.int(fds[1]), text, udp) != 1 {
		return nil, invalid
	}
	c, err := net.FileConn(file)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	var status [1]byte
	_, err = io.ReadFull(c, status[:])
	if !stop() || err != nil || status[0] != 1 {
		c.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, invalid
	}
	link := &chainConn{UnixConn: c.(*net.UnixConn), addr: addr, udp: udp == 1}
	if link.udp {
		return &packetStream{chainConn: link}, nil
	}
	return link, nil
}

type chainConn struct {
	*net.UnixConn
	addr netip.AddrPort
	udp  bool
}

func (c *chainConn) LocalAddr() net.Addr {
	ip := net.IPv4zero
	if c.addr.Addr().Is6() {
		ip = net.IPv6zero
	}
	if c.udp {
		return &net.UDPAddr{IP: ip}
	}
	return &net.TCPAddr{IP: ip}
}
func (c *chainConn) RemoteAddr() net.Addr {
	if c.udp {
		return net.UDPAddrFromAddrPort(c.addr)
	}
	return net.TCPAddrFromAddrPort(c.addr)
}

type packetStream struct {
	*chainConn
	send, receive sync.Mutex
}

func (c *packetStream) Write(data []byte) (int, error) {
	if len(data) > 65535 {
		return 0, io.ErrShortBuffer
	}
	c.send.Lock()
	defer c.send.Unlock()
	buf := make([]byte, 2+len(data))
	binary.BigEndian.PutUint16(buf, uint16(len(data)))
	copy(buf[2:], data)
	if n, err := c.chainConn.Write(buf); err != nil || n != len(buf) {
		c.Close()
		if err == nil {
			err = io.ErrShortWrite
		}
		return 0, err
	}
	return len(data), nil
}
func (c *packetStream) Read(data []byte) (int, error) {
	c.receive.Lock()
	defer c.receive.Unlock()
	var head [2]byte
	if _, err := io.ReadFull(c.chainConn, head[:]); err != nil {
		return 0, err
	}
	size := int(binary.BigEndian.Uint16(head[:]))
	if size > len(data) {
		if _, err := io.ReadFull(c.chainConn, data); err != nil {
			return 0, err
		}
		_, err := io.CopyN(io.Discard, c.chainConn, int64(size-len(data)))
		return len(data), err
	}
	return io.ReadFull(c.chainConn, data[:size])
}

func (d *chainDialer) ListenPacket(ctx context.Context, network, address string, remote netip.AddrPort) (net.PacketConn, error) {
	if !strings.HasPrefix(network, "udp") {
		return nil, invalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ip := net.IPv4zero
	if remote.Addr().Is6() || network == "udp6" {
		ip = net.IPv6zero
	}
	life, cancel := context.WithCancel(context.Background())
	return &chainPackets{d: d, life: life, cancel: cancel, local: &net.UDPAddr{IP: ip},
		streams: make(map[netip.AddrPort]net.Conn), incoming: make(chan response, 32),
		changed: make(chan struct{})}, nil
}

// One independently framed tunnel per UDP remote. A shared PacketConn is
// needed by QUIC, port hopping and other clients that may change peers.
type response struct {
	data []byte
	from net.Addr
	err  error
}
type chainPackets struct {
	d           *chainDialer
	local       net.Addr
	life        context.Context
	cancel      context.CancelFunc
	mu          sync.Mutex
	streams     map[netip.AddrPort]net.Conn
	incoming    chan response
	read, write time.Time
	changed     chan struct{}
}

func (p *chainPackets) LocalAddr() net.Addr { return p.local }
func (p *chainPackets) Close() error {
	p.cancel()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range p.streams {
		s.Close()
	}
	clear(p.streams)
	return nil
}
func (p *chainPackets) SetReadDeadline(t time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.read = t
	close(p.changed)
	p.changed = make(chan struct{})
	return nil
}
func (p *chainPackets) SetWriteDeadline(t time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.write = t
	for _, s := range p.streams {
		s.SetWriteDeadline(t)
	}
	return nil
}
func (p *chainPackets) SetDeadline(t time.Time) error {
	p.SetReadDeadline(t)
	return p.SetWriteDeadline(t)
}
func (p *chainPackets) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		p.mu.Lock()
		deadline, changed := p.read, p.changed
		p.mu.Unlock()
		var tick <-chan time.Time
		if !deadline.IsZero() {
			tick = time.After(time.Until(deadline))
		}
		select {
		case <-p.life.Done():
			return 0, nil, net.ErrClosed
		case <-tick:
			return 0, nil, os.ErrDeadlineExceeded
		case <-changed:
			continue
		case item := <-p.incoming:
			return copy(b, item.data), item.from, item.err
		}
	}
}
func (p *chainPackets) pump(addr netip.AddrPort, c net.Conn) {
	defer recoverFailure()
	defer c.Close()
	defer func() { p.mu.Lock(); delete(p.streams, addr); p.mu.Unlock() }()
	buf := make([]byte, 65535)
	for {
		n, err := c.Read(buf)
		item := response{append([]byte(nil), buf[:n]...), net.UDPAddrFromAddrPort(addr), err}
		select {
		case <-p.life.Done():
			return
		case p.incoming <- item:
		}
		if err != nil {
			return
		}
	}
}
func (p *chainPackets) WriteTo(data []byte, dst net.Addr) (int, error) {
	a, ok := dst.(*net.UDPAddr)
	if !ok || a == nil {
		return 0, invalid
	}
	addr := a.AddrPort()
	addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
	p.mu.Lock()
	if p.life.Err() != nil {
		p.mu.Unlock()
		return 0, net.ErrClosed
	}
	c := p.streams[addr]
	if c == nil {
		if len(p.streams) >= 128 {
			p.mu.Unlock()
			return 0, invalid
		}
		ctx, cancel := context.WithTimeout(p.life, 20*time.Second)
		var err error
		c, err = p.d.DialContext(ctx, "udp", addr.String())
		cancel()
		if err != nil {
			p.mu.Unlock()
			return 0, err
		}
		c.SetWriteDeadline(p.write)
		p.streams[addr] = c
		go p.pump(addr, c)
	}
	p.mu.Unlock()
	return c.Write(data)
}
