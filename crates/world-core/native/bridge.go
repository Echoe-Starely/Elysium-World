package main

import "C"
import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	ob "github.com/metacubex/mihomo/adapter/outbound"
	N "github.com/metacubex/mihomo/common/net"
	M "github.com/metacubex/mihomo/constant"
)

// Handles keep all Go pointers on this side of the ABI. The only OS resource
// passed across it is the owned end of an anonymous, connected socket pair.
var sequence atomic.Uint64
var clients sync.Map // uint64 -> ob.ProxyAdapter
var flows sync.Map   // uint64 -> context.CancelFunc

func main() {}

func recoverFailure() { _ = recover() }

//export WorldClientCheck
func WorldClientCheck(body unsafe.Pointer, size C.int) C.int {
	defer recoverFailure()
	_, udp, err := plan(C.GoBytes(body, size), "")
	if err != nil {
		return 0
	}
	if udp {
		return 2
	}
	return 1
}

//export WorldClientNew
func WorldClientNew(body unsafe.Pointer, size C.int, peer *C.char, home *C.char, route C.ulonglong, callback C.ulonglong) C.ulonglong {
	defer recoverFailure()
	setup(C.GoString(home))
	address := C.GoString(peer)
	var via M.Dialer
	if route != 0 {
		if callback == 0 {
			return 0
		}
		via = &chainDialer{id: uint64(route), dispatch: uintptr(callback), endpoint: address}
	}
	build, _, err := routedPlan(C.GoBytes(body, size), address, via)
	if err != nil {
		return 0
	}
	client, err := build()
	if err != nil {
		return 0
	}
	id := sequence.Add(1)
	clients.Store(id, client)
	return C.ulonglong(id)
}

//export WorldClientClose
func WorldClientClose(id C.ulonglong) {
	if value, ok := clients.LoadAndDelete(uint64(id)); ok {
		go func() { defer recoverFailure(); _ = value.(ob.ProxyAdapter).Close() }()
	}
}

//export WorldFlowCancel
func WorldFlowCancel(id C.ulonglong) {
	if value, ok := flows.LoadAndDelete(uint64(id)); ok {
		value.(context.CancelFunc)()
	}
}

//export WorldFlowOpen
func WorldFlowOpen(id C.ulonglong, fd C.int, target *C.char, udp C.int) C.ulonglong {
	defer recoverFailure()
	file := os.NewFile(uintptr(fd), "world-flow")
	if file == nil {
		return 0
	}
	defer file.Close()
	value, ok := clients.Load(uint64(id))
	if !ok {
		return 0
	}
	metadata := &M.Metadata{NetWork: M.TCP}
	if metadata.SetRemoteAddress(C.GoString(target)) != nil || metadata.DstPort == 0 {
		return 0
	}
	if udp != 0 {
		metadata.NetWork = M.UDP
	}
	stream, err := net.FileConn(file)
	if err != nil {
		return 0
	}
	ctx, cancel := context.WithCancel(context.Background())
	key := sequence.Add(1)
	flows.Store(key, cancel)
	go func() {
		defer recoverFailure()
		defer flows.Delete(key)
		defer cancel()
		defer stream.Close()
		dial, done := context.WithTimeout(ctx, 20*time.Second)
		defer done()
		client := value.(ob.ProxyAdapter)
		if udp != 0 {
			if !client.SupportUDP() {
				return
			}
			pc, err := client.ListenPacketContext(dial, metadata)
			if err != nil {
				return
			}
			done()
			defer pc.Close()
			stop := context.AfterFunc(ctx, func() { _ = stream.Close(); _ = pc.Close() })
			defer stop()
			if _, err := stream.Write([]byte{1}); err != nil {
				return
			}
			packets(ctx, stream, pc, metadata, client.Type() == M.EasyTier)
			return
		}
		conn, err := client.DialContext(dial, metadata)
		for n := 0; client.Type() == M.EasyTier && waitForRoute(dial, n, err); n++ {
			conn, err = client.DialContext(dial, metadata)
		}
		if err != nil {
			return
		}
		done()
		defer conn.Close()
		stop := context.AfterFunc(ctx, func() { _ = stream.Close(); _ = conn.Close() })
		defer stop()
		// Some clients defer the destination header to the first write.
		// Server-first protocols won't send any payload to trigger that write.
		if N.NeedHandshake(conn) {
			_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
			if _, err := conn.Write(nil); err != nil {
				return
			}
			_ = conn.SetWriteDeadline(time.Time{})
		}
		if _, err := stream.Write([]byte{1}); err != nil {
			return
		}
		go func() {
			defer recoverFailure()
			_, err := io.Copy(conn, stream)
			if err == nil {
				err = finishUpload(conn, client.Type())
			}
			if err != nil {
				_ = conn.Close()
			}
		}()
		_, _ = io.Copy(stream, conn)
	}()
	return C.ulonglong(key)
}

type writeCloser interface{ CloseWrite() error }

func finishUpload(conn net.Conn, kind M.AdapterType) error {
	if half, ok := conn.(writeCloser); ok {
		return half.CloseWrite()
	}
	// OpenVPN wraps a per-flow IP-stack TCP socket in ExtendedConn. Its
	// interface hides CloseWrite. Forward FIN to that socket while keeping
	// the download alive. Never close an underlying shared tunnel or mux.
	if kind == M.OpenVPN {
		if half, ok := N.FindUpstream[writeCloser](conn, nil); ok {
			return half.CloseWrite()
		}
	}
	return nil
}

// The EasyTier network stack starts before the first route announcement.
// Retry only when the stack rejected the operation before sending data.
func waitForRoute(ctx context.Context, n int, err error) bool {
	if n >= 10 || !errors.Is(err, syscall.ENETUNREACH) {
		return false
	}
	select {
	case <-ctx.Done():
		return false
	case <-time.After(200 * time.Millisecond):
		return true
	}
}

// A stream pair gives explicit backpressure and cancellation. Frames never
// cross flows and responses from another destination are discarded.
func packets(ctx context.Context, stream net.Conn, pc net.PacketConn, meta *M.Metadata, overlay bool) {
	target := meta.UDPAddr()
	if target == nil {
		return
	}
	go func() {
		defer recoverFailure()
		defer pc.Close()
		buf := make([]byte, 65535)
		var header [2]byte
		for {
			if _, err := io.ReadFull(stream, header[:]); err != nil {
				return
			}
			data := buf[:binary.BigEndian.Uint16(header[:])]
			if _, err := io.ReadFull(stream, data); err != nil {
				return
			}
			written, err := pc.WriteTo(data, target)
			for n := 0; overlay && written == 0 && waitForRoute(ctx, n, err); n++ {
				written, err = pc.WriteTo(data, target)
			}
			if err != nil || written != len(data) {
				return
			}
		}
	}()
	buf := make([]byte, 65537)
	for {
		n, from, err := pc.ReadFrom(buf[2:])
		if err != nil {
			return
		}
		if from == nil || from.String() != target.String() {
			continue
		}
		binary.BigEndian.PutUint16(buf, uint16(n))
		if _, err := stream.Write(buf[:2+n]); err != nil {
			return
		}
	}
}
