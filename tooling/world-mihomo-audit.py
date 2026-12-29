"""Compare a local Mihomo source tree with World. No network or subscription access."""
import argparse
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1] / "crates/world-core"
LOCAL = {"dns", "reject", "direct", "rematch"}
MESH = {"tailscale", "zerotier", "easytier"}
BOUNDARIES = {
    "dns": "按当前 World DNS 策略应答，需配置 DNS",
    "direct": "按 World 直连策略处理，只接收 name 和 type",
    "reject": "直接拒绝，只接收 name 和 type",
    "rematch": "按名称及子规则表重匹配，上限 16 轮，沿用 World 的规则语法",
    "ssh": "仅 TCP，要求 host-key 公钥和密码或内联私钥",
    "zerotier": "仅本地配置，planet 及 state-dir 限制在服务数据目录内",
    "easytier": "仅本地配置，默认关闭入站监听，使用上游内嵌的 WASM 模块",
    "tailscale": "仅本地配置，实测为本地控制面及临时身份",
    "snell": "禁用 unsafe-raw，外层配置仍受 World 校验",
    "ss": "不加载外部插件，禁用明文。动态插件选项由具体实现解析",
    "ssr": "禁用明文，旧算法及参数组合须通过客户端校验",
    "wireguard": "多 peer 仅走 World 的端点及 allowed-ips 检查，扩展库仅单 peer",
    "tuic": "禁止 token 与 UUID 混用，ip 必须是字面地址，连接前须通过 World 端点策略",
    "anytls": "跳过验证时要求同时指定有效证书指纹",
    "hysteria2": "基础配置使用 Quinn，额外窗口、BBR 和 Realm 等进入扩展客户端，Realm 仅本地配置",
    "http": "HTTP CONNECT 仅 TCP",
    "socks5": "保留已有固定落地，可继续连接其他代理",
    "masque": "实测 HTTP/3 CONNECT-IP，h3-l4proxy 上游仅支持 TCP。上游 name-cert-verify 仅为占位，World 拒绝此字段",
    "vless": "独立下行端点仅本地配置",
}

PLUGINS = {
    "obfs": "simpleObfsOption", "gost-plugin": "gostObfsOption", "v2ray-plugin": "v2rayObfsOption",
    "kcptun": "kcpTunOption", "restls": "restlsOption", "jls": "jlsOption", "shadow-tls": "shadowTLSOption",
}


def structures(outbound, namespace="proxy"):
    result = {}
    for f in sorted(outbound.glob("*.go")):
        if f.name.endswith(("_test.go", "_stub.go")):
            continue
        source = f.read_text(encoding="utf-8")
        for name, body in re.findall(r"(?ms)^type (\w+) struct\s*\{(.*?)^\}", source):
            fields = []
            for raw in body.splitlines():
                line = raw.strip()
                if not line or line.startswith("//"):
                    continue
                tag = re.search(rf'{namespace}:"([^,"]+)', line)
                decl = line.split("`",1)[0].split("//",1)[0].strip().split()
                if tag and tag[1] != "-" and len(decl)>1:
                    fields.append((tag[1], decl[1].lstrip("*[]")))
                elif len(decl)==1 and not tag:
                    fields.append(("",decl[0].lstrip("*")))
            result[name] = fields
    return result

def walk(types, name, prefix="", seen=()):
    if name in seen:
        return
    for key, nested in types.get(name, []):
        path = prefix + key
        if key:
            yield path
        yield from walk(types, nested, path+"." if key else prefix, (*seen, name))

def restriction(kind, key):
    """Explicit World boundaries, independent of individual client value checks."""
    if kind in LOCAL:
        if key == "name" or (kind == "rematch" and key in {"target-rematch-name", "target-sub-rule"}):
            return ""
        return "本地策略不接收"
    if key == "dialer-proxy":
        return "必须解析为可用的代理链，组和节点合计至多 32 层"
    if kind == "masque" and key == "name-cert-verify":
        return "拒绝无实际校验的占位项"
    if key in {"interface-name", "routing-mark", "state-dir", "planet"} or any(
        field in key.split(".") for field in ("download-settings", "realm-opts")
    ):
        return "仅本地配置"
    if key.endswith("certificate") or (key.endswith("private-key") and kind not in {"masque", "wireguard", "easytier"}):
        return "只接收内联材料"
    if key.endswith("client-fingerprint"):
        return "限客户端支持的指纹列表"
    if kind == "ssh" and key == "host-key":
        return "必须指定主机公钥"
    if kind == "wireguard" and key.split(".")[0] == "peers":
        return "多对端只走 World 的 WireGuard 实现"
    if kind == "tuic" and key == "ip":
        return "仅 IP 字面量，按实际地址检查"
    if kind == "ss" and key in {"plugin", "plugin-opts"}:
        return "只用内置插件"
    return ""

def audit(upstream):
    src = upstream / "adapter"
    registry = (src/"parser.go").read_text(encoding="utf-8")
    types = structures(src/"outbound")
    dynamic = structures(src/"outbound", "obfs")
    plugin_source = (ROOT/"native/plugins.go").read_text(encoding="utf-8")
    schemas = dict(re.findall(r'(?m)^\s*"([^"]+)":\s*"([^"]+)",',plugin_source))
    assert schemas.keys()==PLUGINS.keys(), schemas.keys() ^ PLUGINS.keys()
    for plugin, name in PLUGINS.items():
        expected = {key for key,_ in dynamic[name]}
        assert expected==set(schemas[plugin].split()), (plugin,expected ^ set(schemas[plugin].split()))
    assert dynamic["ECHOptions"] == types["ECHOptions"]
    go = (ROOT/"native/clients.go").read_text(encoding="utf-8")
    rust = (ROOT/"src/clients.rs").read_text(encoding="utf-8")
    local = (ROOT/"src/profile/nodes.rs").read_text(encoding="utf-8")
    entries = {}
    for kind, opt in re.findall(r'case "([^"]+)":\s*\w+ := &outbound\.(\w+)\{', registry):
        if kind in LOCAL:
            assert f'"{kind}"' in local
        else:
            assert f'"{kind}"' in rust and re.search(
                rf'case "{re.escape(kind)}":(?:(?!\n\tcase ).)*?return typed\(m, via, ob.New{opt.removesuffix("Option")}\)',
                go, re.S), kind
        assert opt in types, (kind,opt)
        keys = set(walk(types,opt))
        if kind in {"ss","snell"}:
            field = "plugin-opts" if kind=="ss" else "obfs-opts"
            for plugin, schema in PLUGINS.items():
                if kind=="snell" and plugin not in {"obfs","shadow-tls","restls","jls"}:
                    continue
                prefix = f"{field}[{plugin}]."
                keys.update(walk(dynamic,schema,prefix))
                if kind=="snell":
                    keys.add(prefix+"mode")
        if 'mapping["smux"]' in registry:
            keys.add("smux")
            keys.update(walk(types,"SingMuxOption","smux."))
        limits = {key: reason for key in sorted(keys) if (reason := restriction(kind, key))}
        entries[kind] = {"upstream_option":opt,"fields":sorted(keys),"boundary":BOUNDARIES.get(kind,""),
                         "local_config_only":kind in MESH, "restrictions":limits}
    registry_types = set(re.findall(r'case "([^"]+)":', registry))
    assert registry_types == entries.keys(), registry_types ^ entries.keys()
    return entries

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("mihomo",type=Path)
    p.add_argument("output",type=Path)
    args=p.parse_args()
    data=audit(args.mihomo)
    count=sum(len(v["fields"]) for v in data.values())
    common=set.intersection(*(set(x["fields"]) for k,x in data.items() if k not in LOCAL))
    lines=["# Mihomo v1.19.36 节点参数核对","",
           f"解析器登记 {len(data)} 类，含 {len(data)-len(LOCAL)} 类远程或组网节点、{len(LOCAL)} 类本地策略。共提取 {count} 个字段路径，跨类型重复计数。",
           "本表核对上游类型、结构字段和 World 入口。字段出现只表示上游提供该选项，无法据此推断每种值或组合都已实测。动态字段按插件分别列出，已核对 7 组 obfs 标签与内置选项表。Snell 中的 obfs 表示 http 和 tls 两种模式。smux 由上游在创建节点后统一解析，含本地策略。","",
           "## 远程节点共有字段","",", ".join(f"`{x}`" for x in sorted(common)),"",
           "接口、路由标记、独立下行及 Realm 配置限制在本地。dialer-proxy 可使用具名节点或策略组，禁止循环和意外直连。TLS 密钥和证书必须内联。",""]
    for name,v in sorted(data.items()):
        lines.extend(["## "+name,""])
        if v["boundary"]:
            lines.extend([v["boundary"]+"。",""])
        fields=set(v["fields"])-(common if name not in LOCAL else set())
        lines.extend([", ".join(f"`{x}`" for x in sorted(fields)),""])
        for reason in sorted(set(v["restrictions"].values())):
            names = [f"`{k}`" for k, r in v["restrictions"].items() if r == reason]
            lines.append(f"- {reason}（{'、'.join(names)}）")
        lines.append("")
    args.output.mkdir(exist_ok=True,parents=True)
    (args.output/"node-options.json").write_text(json.dumps(data,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    (args.output/"node-options.md").write_text("\n".join(lines),encoding="utf-8")
    print(f"PASS {len(data)} types, {count} upstream field paths including shared and nested fields")
