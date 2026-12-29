// Test-only MetaCubeX device_v1 peer. Build independently in a Go module
// with the v3 Linux TUN implementation and metacubex/amneziawg-go/device_v1.
package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	linux "github.com/amnezia-vpn/amneziawg-go/v3/tun"
	legacy "github.com/metacubex/amneziawg-go/device_v1"
	"github.com/metacubex/wireguard-go/conn"
	"github.com/metacubex/wireguard-go/device"
	"github.com/metacubex/wireguard-go/tun"
)

type adapter struct {
	linux.Device
	events chan tun.Event
}

func (a adapter) Events() <-chan tun.Event { return a.events }

func main() {
	// Accept exactly one ephemeral configuration, then wait for EOF.
	in := bufio.NewReader(os.Stdin)
	var config strings.Builder
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			panic("missing test configuration")
		}
		if line == "\n" {
			break
		}
		config.WriteString(line)
	}
	t, err := linux.CreateTUN("awgtest", 1408)
	if err != nil {
		panic(err)
	}
	dev := adapter{t, make(chan tun.Event, 8)}
	go func() {
		defer close(dev.events)
		for ev := range t.Events() {
			dev.events <- tun.Event(ev)
		}
	}()
	d := legacy.NewDevice(dev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, "test"), 2)
	defer d.Close()
	if d.IpcSet(config.String()) != nil {
		panic("test configuration rejected")
	}
	if err = d.Up(); err != nil {
		panic(err)
	}
	fmt.Println("ready")
	in.ReadByte()
}
