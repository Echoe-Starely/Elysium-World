package main

import (
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"

	ob "github.com/metacubex/mihomo/adapter/outbound"
)

// The adapter stores these maps as any and ignores keys that don't belong
// to the selected plugin. Keep a closed schema here. world-mihomo-audit.py
// checks the field names against the upstream obfs tags, including ECH.
var pluginFields = map[string]string{
	"obfs":         "mode host",
	"v2ray-plugin": "mode host path tls ech-opts fingerprint certificate private-key headers skip-cert-verify name-cert-verify mux v2ray-http-upgrade v2ray-http-upgrade-fast-open",
	"gost-plugin":  "mode host path tls ech-opts fingerprint certificate private-key headers skip-cert-verify name-cert-verify mux",
	"shadow-tls":   "password host fingerprint certificate private-key skip-cert-verify name-cert-verify version alpn",
	"restls":       "password host version-hint restls-script fingerprint skip-cert-verify name-cert-verify force-tls12",
	"jls":          "host username password alpn",
	"kcptun":       "key crypt mode conn autoexpire scavengettl mtu ratelimit sndwnd rcvwnd datashard parityshard dscp nocomp acknodelay nodelay interval resend nc sockbuf smuxver smuxbuf framesize streambuf keepalive",
}

// SIP003 links also carry numeric parameters as decimal strings.
func integer(value any) (int, bool) {
	switch n := value.(type) {
	case float64:
		return int(n), n >= 0 && n <= math.MaxInt32 && math.Trunc(n) == n
	case string:
		i, err := strconv.ParseUint(n, 10, 31)
		return int(i), err == nil
	case int:
		return n, n >= 0 && n <= math.MaxInt32
	}
	return 0, false
}

func pluginValue(opts mapping, key string, value any) bool {
	switch key {
	case "headers":
		return check(value, reflect.TypeOf(map[string]string{}))
	case "ech-opts":
		return check(value, reflect.TypeOf(ob.ECHOptions{}))
	case "alpn":
		items, ok := value.([]any)
		for _, item := range items {
			if s, ok := item.(string); !ok || len(s) == 0 || len(s) > 255 {
				return false
			}
		}
		return ok
	case "tls", "skip-cert-verify", "mux", "v2ray-http-upgrade", "v2ray-http-upgrade-fast-open", "force-tls12", "nocomp", "acknodelay":
		_, ok := value.(bool)
		return ok
	case "version", "conn", "autoexpire", "scavengettl", "mtu", "ratelimit", "sndwnd", "rcvwnd", "datashard", "parityshard", "dscp", "nodelay", "interval", "resend", "nc", "sockbuf", "smuxver", "smuxbuf", "framesize", "streambuf", "keepalive":
		n, ok := integer(value)
		if !ok {
			return false
		}
		opts[key] = n
		return true
	default:
		_, ok := value.(string)
		return ok
	}
}

func nonempty(opts mapping, key string) bool {
	v, _ := opts[key].(string)
	return v != ""
}

func validatePlugin(kind string, m mapping) bool {
	var opts mapping
	var plugin string
	switch kind {
	case "ss":
		if n, ok := m["udp-over-tcp-version"]; ok {
			v, valid := integer(n)
			if !valid || v > 2 {
				return false
			}
		}
		if _, ok := m["plugin"]; !ok {
			_, orphan := m["plugin-opts"]
			return !orphan
		}
		plugin, _ = m["plugin"].(string)
		if plugin == "obfs-local" || plugin == "simple-obfs" {
			plugin = "obfs"
			m["plugin"] = plugin
		}
		opts, _ = m["plugin-opts"].(mapping)
	case "snell":
		if _, ok := m["obfs-opts"]; !ok {
			return true
		}
		opts, _ = m["obfs-opts"].(mapping)
		plugin, _ = opts["mode"].(string)
		switch plugin {
		case "http", "tls":
			if v, _ := integer(m["version"]); v == 6 {
				return false
			}
			plugin = "obfs"
		case "shadow-tls", "restls", "jls":
		default:
			return false
		}
	default:
		return true
	}
	schema, ok := pluginFields[plugin]
	if !ok || opts == nil {
		return false
	}
	allowed := strings.Fields(schema)
	for key, value := range opts {
		if kind == "snell" && key == "mode" {
			continue
		}
		if !slices.Contains(allowed, key) || !pluginValue(opts, key, value) {
			return false
		}
	}
	if nonempty(opts, "certificate") != nonempty(opts, "private-key") {
		return false
	}
	switch plugin {
	case "obfs":
		return opts["mode"] == "tls" || opts["mode"] == "http"
	case "v2ray-plugin", "gost-plugin":
		if _, present := opts["mode"]; !present || opts["mode"] == "ws" {
			opts["mode"] = "websocket"
		}
		if opts["tls"] != true && (nonempty(opts, "fingerprint") || nonempty(opts, "certificate") || nonempty(opts, "name-cert-verify") || opts["ech-opts"] != nil) {
			return false
		}
		return opts["mode"] == "websocket" && (opts["v2ray-http-upgrade-fast-open"] != true || opts["v2ray-http-upgrade"] == true)
	case "shadow-tls":
		version := 2
		if v, ok := opts["version"]; ok {
			version = v.(int)
		}
		return version >= 1 && version <= 3 && nonempty(opts, "host") && (version == 1 || nonempty(opts, "password"))
	case "restls":
		return nonempty(opts, "password") && nonempty(opts, "host") && nonempty(opts, "version-hint")
	case "jls":
		return nonempty(opts, "password") && nonempty(opts, "host") && nonempty(opts, "username")
	case "kcptun":
		// The upstream defaults silently replace unknown modes and ciphers.
		if mode, ok := opts["mode"].(string); ok && !slices.Contains([]string{"normal", "fast", "fast2", "fast3", "manual"}, mode) {
			return false
		}
		if crypt, ok := opts["crypt"].(string); ok && !slices.Contains(strings.Fields("null tea xor none aes aes-128 aes-192 blowfish twofish cast5 3des xtea salsa20 aes-128-gcm"), crypt) {
			return false
		}
		for k, limit := range map[string]int{"conn": 128, "mtu": 1500, "smuxver": 2, "sndwnd": 65535, "rcvwnd": 65535, "dscp": 63, "datashard": 255, "parityshard": 255, "framesize": 65535, "sockbuf": 1 << 26, "smuxbuf": 1 << 27, "streambuf": 1 << 27} {
			if n, _ := opts[k].(int); n > limit {
				return false
			}
		}
		return true
	}
	return false
}
