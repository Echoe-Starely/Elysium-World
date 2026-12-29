"""Check local subscriptions offline. Report counts only. Payloads remain in tmpfs.

Run inside an empty network namespace. Each positional argument must be a
local file. Requires PyYAML for an independent count of the original nodes.
Only the inline node lists are sent through both routing parsers.
"""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time

import yaml


def invoke(cmd, directory, data=None):
    return subprocess.run(cmd, input=data, capture_output=True, cwd=directory, timeout=15,
                          env=dict(os.environ, HOME=str(directory), TOKIO_WORKER_THREADS="2",
                                   GOMAXPROCS="2"))


def compare(args, root, snapshot, index):
    raw = snapshot.read_bytes()
    source = yaml.safe_load(raw)
    original = source.get("proxies", [])
    result = dict(snapshot=index, sourceNodes=len(original), sourceRules=len(source.get("rules", [])),
                  sourceGroups=len(source.get("proxy-groups", [])),
                  sourceRuleProviders=len(source.get("rule-providers", {})))
    for mode in ("inspect", "render"):
        cmd = [args.core, "profile-v1", mode, "-"]
        if mode == "render":
            cmd.extend(["rendered.json", "rule"])
        p = invoke(cmd, root, raw)
        result[mode] = p.returncode == 0
    if not result["render"]:
        return result
    doc = json.loads((root/"rendered.json").read_bytes())
    nodes = doc.get("proxies", [])
    # Neither implementation should silently lose or substitute a node.
    def keys(items):
        return Counter((n["name"], n["type"], n["server"], int(n["port"])) for n in items)
    result["sameEndpoints"] = keys(original) == keys(nodes)
    result["unchanged"] = original == nodes
    safe_types = {"ss", "ssr", "vmess", "vless", "trojan", "anytls", "hysteria2",
                  "hysteria", "tuic", "snell", "socks5", "http", "https", "wireguard"}
    result["nodes"] = len(nodes)
    result["types"] = Counter(n.get("type") if n.get("type") in safe_types else "other" for n in nodes)
    result["rules"] = len(doc.get("rules", []))
    result["providers"] = len(doc.get("proxy-providers", {}))
    if not nodes:
        return result
    assert all(isinstance(n, dict) and n.get("type") in safe_types for n in nodes)
    # No configuration services, external provider downloads, local file paths or control ports.
    forbidden = {"private-key", "certificate", "ca", "state-dir", "plugin", "interface-name",
                 "routing-mark", "proxy-provider", "dialer-proxy"}
    assert not any(forbidden.intersection(n) for n in nodes + original)
    assert result["sameEndpoints"]
    result["metadata"] = sum("client-metadata" in n for n in nodes)
    result["metadata_types"] = Counter(type(n["client-metadata"]).__name__ for n in nodes if "client-metadata" in n)
    result["skip_verify"] = sum(n.get("skip-cert-verify") is True for n in nodes)
    result["browser_fp"] = sum(bool(n.get("client-fingerprint")) for n in nodes)
    result["cert_fp"] = sum(bool(n.get("fingerprint")) for n in nodes)

    sock = root/"ctl"
    profile = {"proxies": original, "rules": ["MATCH,REJECT"]}
    conf = root/"nodes.json"
    conf.write_text(json.dumps(profile, ensure_ascii=False))
    boot = {"listen": "127.0.0.1:37613", "control_socket": str(sock),
            "profiles": {"snapshot": conf.name}, "active": "snapshot"}
    boot_path = root/"boot.json"
    boot_path.write_text(json.dumps(boot))
    result["worldList"] = invoke([args.core, "check", boot_path], root).returncode == 0
    def mi_check():
        return invoke([args.mihomo, "-d", root, "-t", "-f", conf], root)
    mi = mi_check()
    result["mihomoList"] = mi.returncode == 0
    if mi.returncode != 0:
        result["diagnostic"] = [t for t in ("yaml", "unicode", "error", "duplicate", "exists", "not found",
            "unmarshal", "invalid", "proxy", "resolve", "geoip", "dns", "mapping", "escape", "denied")
            if t.encode() in (mi.stdout+mi.stderr).lower()]
    if result["worldList"]:
        proc = subprocess.Popen([args.core, boot_path], cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(100):
                if sock.exists() or proc.poll() is not None:
                    break
                time.sleep(.03)
            status = invoke([args.core, "ctl", sock, "status"], root)
            assert status.returncode == 0
            rows = json.loads(status.stdout)["nodes"]
            result["listed"] = len(rows)
            result["supported"] = sum(r["supported"] for r in rows.values())
            result["reasons"] = Counter(r["unsupportedReason"] for r in rows.values() if not r["supported"])
            assert all(re.fullmatch("[a-z0-9_]+", reason) for reason in result["reasons"])
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(5)
    conf.write_text(json.dumps({"proxies":[dict(n,name="node"+str(j)) for j,n in enumerate(nodes)],"rules":["MATCH,REJECT"]}))
    result["mi_ascii_names"] = mi_check().returncode == 0
    for label, group in [("nodes", original), ("negative", [{"type":"bad-protocol", "name":"invalid","port":443,"server":"invalid.test"}])]:
        good_world = good_mihomo = 0
        for n in group:
            conf.write_text(json.dumps({"proxies":[n],"proxy-groups":[{"name":"TestSingleGroup","type":"select","proxies":[n["name"]]}],
                                        "rules":["MATCH,TestSingleGroup"]},ensure_ascii=False))
            good_world += invoke([args.core,"check",boot_path],root).returncode == 0
            good_mihomo += invoke([args.mihomo,"-d",root,"-t","-f",conf],root).returncode == 0
        result[label+"World"] = good_world
        result[label+"Mihomo"] = good_mihomo
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("core", "mihomo"):
        parser.add_argument("--"+key, required=True, type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("snapshots", type=Path, nargs="+")
    args = parser.parse_args()
    assert __debug__ and os.readlink("/proc/self/ns/net") != os.readlink("/proc/1/ns/net")
    assert [name for _, name in socket.if_nameindex()] == ["lo"]
    os.umask(0o077)
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    for i, snapshot in enumerate(args.snapshots, 1):
        try:
            with tempfile.TemporaryDirectory(dir="/dev/shm") as tmp:
                result = compare(args, Path(tmp), snapshot, i)
                print(json.dumps(result), flush=True)
                assert result["inspect"] and result["render"]
                assert result["worldList"] and result["mihomoList"]
                assert result["listed"] == result["supported"] == result["nodes"] > 0
                assert result["nodesWorld"] == result["nodesMihomo"] == result["nodes"]
                assert not result["negativeWorld"] and not result["negativeMihomo"]
        except Exception as err:
            print(json.dumps(dict(snapshot=i, error=type(err).__name__)), flush=True)
            raise SystemExit(1) from None
