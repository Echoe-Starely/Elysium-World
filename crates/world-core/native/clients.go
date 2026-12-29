// Package main builds a static client library. Only the individual outbound
// constructors are used. There is no daemon, config loader, listener or router.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"reflect"
	"strings"
	"sync"

	ob "github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/structure"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

type mapping = map[string]any
type factory func() (ob.ProxyAdapter, error)

var invalid = errors.New("unsupported client options")
var initialize sync.Once

// Never run a constructor just to enumerate subscription entries. Check all
// tagged struct fields first, including embedded BasicOption and nested TLS
// options. Upstream's weak decoder intentionally ignores unknown keys.
func fields(t reflect.Type, allowed map[string]reflect.Type) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.Anonymous && f.Type.Kind() == reflect.Struct {
			fields(f.Type, allowed)
		} else if key, _, _ := strings.Cut(f.Tag.Get("proxy"), ","); key != "" && key != "-" {
			allowed[key] = f.Type
		}
	}
}
func check(v any, t reflect.Type) bool {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Struct:
		m, ok := v.(mapping)
		if !ok {
			return false
		}
		keys := map[string]reflect.Type{}
		fields(t, keys)
		for k, value := range m {
			field, ok := keys[k]
			if !ok || !check(value, field) {
				return false
			}
		}
	case reflect.Slice:
		if a, ok := v.([]any); ok {
			for _, item := range a {
				if !check(item, t.Elem()) {
					return false
				}
			}
		}
	case reflect.Bool:
		_, ok := v.(bool)
		return ok
	case reflect.Map:
		if t.Elem().Kind() == reflect.String {
			m, ok := v.(mapping)
			if !ok {
				return false
			}
			for _, value := range m {
				if _, ok := value.(string); !ok {
					return false
				}
			}
		}
	}
	return v != nil
}
func decode(m mapping, dest any) error {
	if !check(m, reflect.TypeOf(dest)) {
		return invalid
	}
	return structure.NewDecoder(structure.Option{TagName: "proxy", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer}).Decode(m, dest)
}
func typed[T any, P ob.ProxyAdapter](m mapping, via C.Dialer, newClient func(T) (P, error)) (factory, error) {
	var option T
	if err := decode(m, &option); err != nil {
		return nil, err
	}
	if via != nil {
		// All adapters in selectClient embed BasicOption. Inject only after
		// decoding. Missing hooks must fail instead of silently dialing direct.
		field := reflect.ValueOf(&option).Elem().FieldByName("BasicOption")
		if !field.IsValid() || !field.CanAddr() {
			return nil, invalid
		}
		basic, ok := field.Addr().Interface().(*ob.BasicOption)
		if !ok {
			return nil, invalid
		}
		basic.DialerForAPI = via
		basic.DialerProxy = "world"
	}
	return func() (ob.ProxyAdapter, error) { return newClient(option) }, nil
}
func selectClient(kind string, m mapping, endpoint string, via C.Dialer) (factory, error) {
	switch kind {
	case "anytls":
		return typed(m, via, ob.NewAnyTLS)
	case "gost-relay":
		return typed(m, via, ob.NewGostRelay)
	case "hysteria":
		return typed(m, via, ob.NewHysteria)
	case "hysteria2":
		return typed(m, via, ob.NewHysteria2)
	case "http":
		return typed(m, via, ob.NewHttp)
	case "mieru":
		return typed(m, via, ob.NewMieru)
	case "naive":
		return typed(m, via, ob.NewNaive)
	case "openvpn":
		// The direct default is 1500. A second UDP encapsulation can
		// fragment full-sized tunnel packets even on a 1500-byte link.
		// Keep an explicitly configured tunnel MTU.
		if via != nil && m["proto"] != "tcp" && m["mtu"] == nil {
			m["mtu"] = 1280
		}
		return typed(m, via, ob.NewOpenVPN)
	case "shadowquic":
		return typed(m, via, ob.NewShadowQuic)
	case "snell":
		return typed(m, via, ob.NewSnell)
	case "socks5":
		if endpoint != "" && m["tls"] == true {
			// NewSocks5 uses Server as the TLS identity. Its Base supplies
			// the dial address for TCP and UDP ASSOCIATE. Pin only the latter.
			return typed(m, via, func(opt ob.Socks5Option) (*ob.Socks5, error) {
				client, err := ob.NewSocks5(opt)
				if err != nil {
					return nil, err
				}
				// Base owns the dialer as well as the address. Build it with
				// the same options and retain the named client's TLS config.
				opt.Server = endpoint
				pinned, err := ob.NewSocks5(opt)
				if err != nil {
					return nil, err
				}
				client.Base = pinned.Base
				return client, nil
			})
		}
		return typed(m, via, ob.NewSocks5)
	case "ss":
		return typed(m, via, ob.NewShadowSocks)
	case "ssr":
		return typed(m, via, ob.NewShadowSocksR)
	case "ssh":
		return typed(m, via, ob.NewSsh)
	case "sudoku":
		return typed(m, via, ob.NewSudoku)
	case "masque":
		return typed(m, via, ob.NewMasque)
	case "trusttunnel":
		return typed(m, via, ob.NewTrustTunnel)
	case "trojan":
		return typed(m, via, ob.NewTrojan)
	case "tuic":
		return typed(m, via, ob.NewTuic)
	case "vless":
		return typed(m, via, ob.NewVless)
	case "vmess":
		return typed(m, via, ob.NewVmess)
	case "wireguard":
		return typed(m, via, ob.NewWireGuard)
	case "easytier":
		return typed(m, via, ob.NewEasyTier)
	case "tailscale":
		return typed(m, via, ob.NewTailscale)
	case "zerotier":
		return typed(m, via, ob.NewZeroTier)
	}
	return nil, invalid
}

func plan(input []byte, address string) (factory, bool, error) {
	return routedPlan(input, address, nil)
}
func routedPlan(input []byte, address string, via C.Dialer) (factory, bool, error) {
	var m mapping
	if json.Unmarshal(input, &m) != nil {
		return nil, false, invalid
	}
	kind, _ := m["type"].(string)
	delete(m, "type")
	if _, ok := m["dialer-proxy"]; ok || !validatePlugin(kind, m) {
		return nil, false, invalid
	}
	// File-backed material is never obtained from a subscription. Rust checks
	// inline keys and limits stateful mesh clients to local configurations.
	mesh := kind == "easytier" || kind == "tailscale" || kind == "zerotier"
	if mesh {
		if m["state-dir"] == nil {
			sum := sha256.Sum256([]byte(fmt.Sprint(m["name"])))
			m["state-dir"] = fmt.Sprintf("%s/%x", kind, sum[:12])
		}
		dir, ok := m["state-dir"].(string)
		if !ok || !filepath.IsLocal(dir) || filepath.Clean(dir) == "." {
			return nil, false, invalid
		}
		if kind == "easytier" && m["listeners"] == nil && m["no-listener"] == nil {
			m["no-listener"] = true
		}
	} else if address != "" {
		if _, err := netip.ParseAddr(address); err != nil {
			return nil, false, invalid
		}
		// Use only an endpoint already resolved and checked by World.
		host := m["server"]
		if kind != "socks5" || m["tls"] != true {
			m["server"] = address
		}
		name := "sni"
		switch kind {
		case "vmess", "vless":
			name = "servername"
		case "http", "gost-relay", "hysteria", "hysteria2", "tuic", "trojan", "anytls", "shadowquic", "naive", "trusttunnel":
		default:
			name = ""
		}
		if name != "" && (m[name] == nil || m[name] == "") {
			m[name] = host
		}
	}
	udp, _ := m["udp"].(bool)
	switch kind {
	case "ssh", "http":
		udp = false
		delete(m, "udp")
	case "sudoku":
		udp = m["udp"] != false && m["udp-mode"] != "off"
		delete(m, "udp")
	case "hysteria", "hysteria2", "tuic", "shadowquic":
		udp = m["udp"] != false
		delete(m, "udp")
	}
	var mux ob.SingMuxOption
	if raw, ok := m["smux"]; ok {
		data, ok := raw.(mapping)
		if !ok || decode(data, &mux) != nil {
			return nil, false, invalid
		}
		delete(m, "smux")
	}
	build, err := selectClient(kind, m, address, via)
	if err != nil {
		return nil, false, err
	}
	if mux.Enabled {
		if !mux.OnlyTcp {
			udp = true
		}
		return func() (ob.ProxyAdapter, error) {
			client, err := build()
			if err != nil {
				return nil, err
			}
			wrapped, err := ob.NewSingMux(mux, client)
			if err != nil {
				_ = client.Close()
				return nil, err
			}
			return wrapped, nil
		}, udp, nil
	}
	return build, udp, nil
}

func setup(home string) {
	initialize.Do(func() {
		C.SetHomeDir(home)
		log.SetLevel(log.SILENT)
	})
}
