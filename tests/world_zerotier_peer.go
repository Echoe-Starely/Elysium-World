// A private two-node, controllerless ZeroTier network. Both identities
// and its custom planet are disposable and have no external roots.
package main

import (
	"fmt"
	zt "github.com/metacubex/zerotier-go"
	"github.com/metacubex/zerotier-go/iplink"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"time"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	if os.Getenv("WORLD_TEST_NETNS") != "1" {
		panic("requires isolated namespace")
	}
	ep := netip.MustParseAddrPort("10.77.83.2:24443")
	sock, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(ep))
	check(err)
	id, err := zt.GenerateIdentity()
	check(err)
	pub, err := zt.ParseIdentity(id.PublicString())
	check(err)
	planet := zt.World{Type: zt.WorldTypePlanet, ID: 42, Timestamp: uint64(time.Now().UnixMilli()),
		UpdatesMustBeSignedBy: pub.PublicKey(), Roots: []zt.WorldRoot{{Identity: pub, Endpoints: []netip.AddrPort{ep}}}}
	data, err := planet.Serialize()
	check(err)
	check(os.WriteFile("networks/test-planet", data, 0600))
	network := uint64(0xffac000000000001) | (id.Address().Uint64() << 8)
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	check(err)
	req, err := unix.NewIfreq("worldtest0")
	check(err)
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	check(unix.IoctlIfreq(fd, unix.TUNSETIFF, req))
	check(unix.SetNonblock(fd, true))
	file := os.NewFile(uintptr(fd), "worldtest0")
	defer file.Close()
	var link *iplink.Link
	node, err := zt.NewNode(zt.NodeConfig{Identity: id, Planet: &planet,
		Sender: zt.WireSenderFunc(func(_ int64, peer netip.AddrPort, b []byte) error {
			if peer.Addr().String() != "10.77.83.1" {
				return nil
			}
			_, err := sock.WriteToUDPAddrPort(b, peer)
			return err
		}),
		OnFrame: func(frame zt.Frame) {
			p, err := link.HandleFrame(frame)
			if err == nil && len(p) > 0 {
				file.Write(p)
			}
		},
		DirectPaths: func() []netip.AddrPort { return []netip.AddrPort{ep} },
	})
	check(err)
	link, err = iplink.New(network, node)
	check(err)
	check(node.Join(network))
	cfg, ok := node.Network(network)
	if !ok {
		panic("missing link")
	}
	check(link.ApplyNetworkConfig(cfg.Config))
	var ip netip.Addr
	for _, p := range cfg.Config.Assigned {
		if p.Addr().Is4() {
			ip = p.Addr()
		}
	}
	if !ip.IsValid() {
		panic("no v4")
	}
	check(exec.Command("ip", "addr", "add", ip.String()+"/8", "dev", "worldtest0").Run())
	check(exec.Command("ip", "link", "set", "dev", "worldtest0", "mtu", "1400", "up").Run())
	go func() {
		b := make([]byte, 65535)
		for {
			n, err := file.Read(b)
			check(err)
			_ = link.WritePacket(b[:n])
		}
	}()
	go func() {
		for {
			node.ProcessBackgroundTasks(time.Now())
			time.Sleep(150 * time.Millisecond)
		}
	}()
	for _, port := range []string{":25444", ":25445"} {
		l, err := net.Listen("tcp4", ip.String()+port)
		check(err)
		go func() {
			for {
				c, err := l.Accept()
				check(err)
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
	pc, err := net.ListenPacket("udp4", ip.String()+":25444")
	check(err)
	go func() {
		b := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFrom(b)
			check(err)
			_, err = pc.WriteTo(b[:n], from)
			check(err)
		}
	}()
	fmt.Printf("ready %s %016x\n", ip, network)
	buf := make([]byte, 65535)
	for {
		n, from, err := sock.ReadFromUDPAddrPort(buf)
		check(err)
		_ = node.ProcessWirePacket(1, from, buf[:n], time.Now())
	}
}
