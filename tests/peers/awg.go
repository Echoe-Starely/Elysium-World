// A test-only amneziawg-go peer for world_extended_interop.py. Build this
// single file from the upstream Go module. No UAPI socket or host routes.
package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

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
	t, err := tun.CreateTUN("awgtest", 1408)
	if err != nil {
		panic(err)
	}
	d := device.NewDevice(t, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, "test"))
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
