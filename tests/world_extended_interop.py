"""World native protocol tests. Run as unshare -n -- python3 -B tests/world_extended_interop.py."""
import argparse
import asyncio
import base64
import hashlib
import ssl
from urllib.parse import quote
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
from contextlib import asynccontextmanager
from world_protocol_interop import (
    certificates, child, isolated_peer, transparent_network, transparent_echo,
    stop, unused_port, request, transfer, ORIGIN, PEER,
)

WG_IP = "10.77.93.1"
WG_DNS = "10.77.94.2"
PORT = 24443


def wireguard(args, enter):
    def command(*cmd, data=None):
        return subprocess.check_output([*enter, *cmd], input=data, timeout=5)
    def pair():
        secret = command(args.wg, "genkey")
        return secret, command(args.wg, "pubkey", data=secret).decode().strip()
    client, public_client = pair()
    server, public_server = pair()
    shared = command(args.wg, "genpsk")
    command("ip", "link", "add", "wgpeer", "type", "wireguard")
    command("ip", "addr", "add", "10.77.93.2/30", "dev", "wgpeer")
    command(args.wg, "set", "wgpeer", "listen-port", str(PORT+1), "private-key", "/dev/stdin", data=server)
    command(args.wg, "set", "wgpeer", "peer", public_client, "preshared-key", "/dev/stdin",
            "allowed-ips", WG_IP + "/32", data=shared)
    command("ip", "link", "set", "wgpeer", "up")
    base = {"type": "wireguard", "ip": WG_IP + "/32", "mtu": 1408,
            "private-key": client.decode().strip(), "persistent-keepalive": 25}
    peer = {"public-key": public_server, "pre-shared-key": shared.decode().strip(),
            "allowed-ips": [ORIGIN + "/32"], "server": PEER, "port": PORT+1}
    yield "wireguard", {**base, **peer}, None, True

    dns_key, dns_pub = pair()
    command("ip", "link", "add", "wgdns", "type", "wireguard")
    command("ip", "addr", "add", WG_DNS + "/32", "dev", "wgdns")
    command(args.wg, "set", "wgdns", "listen-port", str(PORT+3), "private-key", "/dev/stdin", data=dns_key)
    command(args.wg, "set", "wgdns", "peer", public_client, "allowed-ips", WG_IP + "/32")
    command("ip", "link", "set", "wgdns", "up")
    command("ip", "route", "add", WG_IP + "/32", "dev", "wgdns", "table", "154")
    command("ip", "rule", "add", "from", WG_DNS + "/32", "lookup", "154")
    dns = {"public-key": dns_pub, "server": PEER, "port": str(PORT+3), "allowed-ips": [WG_DNS + "/32"]}
    node = {**base, "type": "wg", "peers": [dns, peer], "remote-dns-resolve": True, "dns": [WG_DNS]}
    yield "wireguard-dns", node, None, True


DNS_PEER = """
import socket, sys
ip, client, answer = sys.argv[1:]
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.bind((ip, 53))
    print("ready", flush=True)
    while True:
        data, addr = s.recvfrom(2048)
        if addr[0] != client or b'wireguard' not in data or b'invalid' not in data:
            continue
        question = data[12:data.index(bytes([0]), 12)+5]
        response = data[:2] + bytes.fromhex("81800001000100000000") + question
        response += bytes.fromhex("c00c000100010000001e0004") + socket.inet_aton(answer)
        s.sendto(response, addr)
"""


# Restls keeps the TLS connection open for the lifetime of each stream.
# A serial TLS server would stall other handshakes during a UDP association.
COVER = """
import asyncio, ssl, sys
async def session(reader, writer):
    try:
        await reader.read(4096)
    finally:
        writer.close()

async def main():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("server.pem", "server.key")
    ctx.set_alpn_protocols(["http/1.1"])
    ctx.minimum_version = ctx.maximum_version = getattr(ssl.TLSVersion, sys.argv[3])
    if len(sys.argv) < 5:
        ctx.num_tickets = 0
        ctx.options |= ssl.OP_NO_TICKET
    def observe(sock, name, config):
        with open("cover-count", "ab") as count:
            count.write(b".")
    ctx.set_servername_callback(observe)
    async with await asyncio.start_server(session, sys.argv[1], int(sys.argv[2]), ssl=ctx) as server:
        print("ready", flush=True)
        await server.serve_forever()
asyncio.run(main())
"""


RESERVED_PEER = """
import socket, sys
addr = (sys.argv[1], int(sys.argv[2]))
backend = ("127.0.0.1", addr[1]+1)
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(addr)
    print("ready", flush=True)
    while True:
        packet, sender = sock.recvfrom(65535)
        if sender[1] == backend[1]:
            sock.sendto(packet[:1] + bytes([11,22,33]) + packet[4:], client)
        else:
            assert packet[1:4] == bytes([11,22,33])
            client = sender
            sock.sendto(packet[:1] + bytes(3) + packet[4:], backend)
"""


# Observe both 1.5 preambles before forwarding to the independent Go peer.
# Drop only the first initiation to force the actual retry timer to fire.
LEGACY_PEER = """
import socket, sys, time
addr = (sys.argv[1], int(sys.argv[2]))
backend = (addr[0], addr[1]+1)
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(addr)
    print("ready", flush=True)
    pending, attempts = [], 0
    while True:
        packet, sender = sock.recvfrom(65535)
        if sender == backend:
            sock.sendto(packet, client)
            continue
        client = sender
        if attempts < 2:
            if len(packet) != 167 or int.from_bytes(packet[19:23], "little") != 123:
                pending.append(packet)
                continue
            assert all(12 <= len(p) <= 64 for p in pending[-3:])
            if attempts == 0:
                assert len(pending) == 5
                assert pending[0][:10] == bytes.fromhex("0abc") + bytes(8)
                assert abs(int.from_bytes(pending[0][10:], "big") - time.time()) < 10
                assert len(pending[1]) == 8 and pending[1].isalnum()
                attempts, pending = 1, []
                continue
            assert len(pending) == 6
            assert pending[0] == b"J1" + (7).to_bytes(8, "big")
            assert pending[1].isdigit() and len(pending[1]) == 9 and len(pending[2]) == 7
            print("retry", flush=True)
            attempts += 1
        sock.sendto(packet, backend)
"""


def awg_variants(args, enter):
    def keypair():
        key = subprocess.check_output([*enter, args.wg, "genkey"])
        pub = subprocess.check_output([*enter, args.wg, "pubkey"], input=key)
        return key.decode().strip(), pub.decode().strip()

    private, public = keypair()
    server, peer = keypair()
    psk = base64.b64encode(secrets.token_bytes(32)).decode()
    hpk = base64.b64encode(secrets.token_bytes(32)).decode()
    base = {"type": "wireguard", "ip": WG_IP, "mtu": 1408, "private-key": private,
            "allowed-ips": [ORIGIN + "/32"], "pre-shared-key": psk, "public-key": peer}
    common = dict(jc=3, jmin=12, jmax=64, s1=19, s2=34, h1=123, h2=456, h3=789, h4=999)
    v2 = dict(common, version=2, s3=11, s4=12, h1="100-150", h4="1000-2000", i1="<r 12>", i3="<t>")
    v3 = dict(v2, version=3, s3=17, s4=16, **{"header-protection-key": hpk, "content-padding-addition": "4-16",
                                  "rekey-after-time": "110-130"})
    for name, opts in [
        *([("awg15", dict(common, version=1.5, itime=60, i1="<b 0xabc><c><t>", i2="<wt 3><rc 8>",
                          j1="<b 0x4a31><c>", j2="<rd 9>", j3="<r 7>"))] if args.awg_legacy else []),
        ("awg-basic", common), ("awg2", v2), ("awg3", v3),
        ("awg31", dict(v3, **{"random-trailers": True, "disable-cookies": True})),
    ]:
        settings = {"private_key": base64.b64decode(server).hex(), "listen_port": PORT}
        for k, value in opts.items():
            if k == "version":
                continue
            if k == "header-protection-key":
                value = base64.b64decode(value).hex()
            settings[k.replace("-", "_")] = str(value).lower() if isinstance(value, bool) else value
        settings.update(public_key=base64.b64decode(public).hex(), preshared_key=base64.b64decode(psk).hex(),
                        allowed_ip=WG_IP + "/32")
        yield name, dict(base, **{"amnezia-wg-option": opts}), settings, True


@asynccontextmanager
async def awg_peer(binary, enter, settings):
    proc = await asyncio.create_subprocess_exec(*enter, binary, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        proc.stdin.write(("".join(f"{k}={v}\n" for k, v in settings.items()) + "\n").encode())
        await proc.stdin.drain()
        assert await asyncio.wait_for(proc.stdout.readline(), 3) == b"ready\n"
        subprocess.run([*enter, "ip", "addr", "add", "10.77.93.2/30", "dev", "awgtest"], check=True)
        subprocess.run([*enter, "ip", "link", "set", "awgtest", "up"], check=True)
        yield
    finally:
        proc.stdin.close()
        try:
            await asyncio.wait_for(proc.wait(), 2)
        except asyncio.TimeoutError:
            await stop(proc)


def outer_variants(root, key):
    pin = certificate_pin(root)
    for name in ("shadow-tls1", "shadow-tls2", "shadow-tls3", "shadow-tls3-pin", "shadow-tls3-ca", "shadow-tls3-tls12-pin", "restls12", "restls13", "jls"):
        password = secrets.token_hex(16)
        opts = {"host": "localhost", "password": password}
        dest = f"{PEER}:{PORT+10}"
        if name.startswith("shadow-tls"):
            version = int(name[len("shadow-tls")])
            plugin = field = "shadow-tls"
            opts.update(version=version, fingerprint=pin)
            server = dict(enable=True, version=version, handshake=dict(dest=dest))
            if version == 3:
                server["users"] = [dict(name="alice", password=password)]
                if not name.endswith("-pin"):
                    del opts["fingerprint"]
                if name.endswith("-ca"):
                    opts["ca-str"] = (root / "ca.pem").read_text()
                opts["strict-mode"] = "tls12" not in name
                if not name.endswith("-ca"):
                    opts["client-fingerprint"] = "chrome"
            elif version == 2:
                server["password"] = password
            else:
                del opts["password"]
        elif name.startswith("restls"):
            plugin, field = "restls", "res-tls"
            opts.update({"version-hint": name[3:], "restls-script": "300~40,400,600", "fingerprint": pin})
            server = dict(enable=True, dest=dest, password=password)
        else:
            plugin, field = "jls", "jls-config"
            opts["username"] = "alice"
            server = dict(enable=True, dest=dest, sni="localhost", users=[dict(username="alice", password=password)])
        ss = dict(type="ss", cipher="aes-128-gcm", password=key)
        node = dict(ss, plugin=plugin, **{"plugin-opts": opts})
        inbound = dict(ss, type="shadowsocks", udp=True, **{field: server})
        yield "ss-" + name, node, inbound, True
        snell = dict(type="snell", version=6 if name.startswith("shadow-tls3") or name.endswith("3") else 3, psk=key)
        node = dict(snell, **{"obfs-opts": dict(opts, mode=plugin)})
        yield "snell-" + name, node, dict(snell, udp=True, **{field: server}), True
        if plugin == "restls":
            defaults = dict(node["obfs-opts"])
            del defaults["restls-script"]
            yield "snell-default-" + name, dict(snell, **{"obfs-opts": defaults}), dict(snell, udp=True, **{field: server}), True


def variants(args, root, enter):
    key = secrets.token_hex(16)
    ca = (root / "ca.pem").read_text()
    if args.clients:
        user = dict(username="fixture", password=key)
        for transport in ("TCP", "UDP"):
            yield "mieru-" + transport.lower(), dict(type="mieru", transport=transport, **user), dict(
                type="mieru", transport=transport, users={"fixture":key}), True
        for quic in (False, True):
            yield "trusttunnel-" + ("quic" if quic else "h2"), dict(type="trusttunnel", quic=quic,
                sni="localhost", fingerprint=certificate_pin(root), **user), {
                "type":"trusttunnel", "users":[user], "network":["udp" if quic else "tcp"],
                "certificate":"server.pem", "private-key":"server.key"}, True
        yield "sudoku", dict(type="sudoku", key=key), dict(type="sudoku", key=key), True
        for stream in (False, True):
            yield "shadowquic-" + ("stream" if stream else "native"), {
                "type":"shadowquic", "sni":"localhost", "udp-over-stream":stream, **user}, {
                "type":"shadowquic", "users":[user], "jls-upstream":{"addr":"127.0.0.1:1"}}, True
        if args.client_peer:
            yield "socks5-tls", dict(type="socks5", tls=True, fingerprint=certificate_pin(root), **user), dict(
                type="socks5", tls=True, **user), False
            yield "http-validated", dict(type="http", headers={"X-World-Test":"validated"}, **user), dict(
                type="http", **user), False
            hostkey = root / "ssh-ed25519"
            subprocess.run(["ssh-keygen","-q","-N","","-t","ed25519","-f",hostkey],check=True)
            pub = hostkey.with_suffix(".pub").read_text().strip()
            yield "ssh", {"type":"ssh","host-key":[pub],**user}, dict(type="ssh",**user), False
            for tls in (False, True):
                extra = dict(tls=True, sni="localhost", fingerprint=certificate_pin(root)) if tls else {}
                yield "gost-relay" + ("-tls" if tls else ""), dict(type="gost-relay", **user, **extra), dict(
                    type="gost-relay", tls=tls, **user), True
        if args.easytier_peer:
            yield "easytier", {"type":"easytier", "network-name":"world-fixture","network-secret":key,
                "hostname":"world","ipv4":"192.0.2.76/24", "peers":["tcp://" + PEER + ":" + str(PORT)],
                "no-listener":True}, dict(secret=key), True
        if args.masque_peer:
            def ec(*params):
                return subprocess.check_output(["openssl","ec",*params], cwd=root, stderr=subprocess.PIPE)
            subprocess.run(["openssl","ecparam","-name","prime256v1","-genkey","-noout","-out","masque.key"],
                           cwd=root,check=True)
            ec("-in","masque.key","-pubout","-outform","DER","-out","masque-client.pub")
            private = ec("-in","masque.key","-outform","DER")
            public = ec("-in","server.key","-pubout","-outform","DER")
            yield "masque-h3", {"type":"masque", "ip":"10.77.99.2","mtu":1280, "sni":"localhost",
                "uri":"https://localhost/","private-key":base64.b64encode(private).decode(),
                "public-key":base64.b64encode(public).decode()}, {}, True
        if args.openvpn:
            def openssl(*params):
                subprocess.run(["openssl", *params], cwd=root, capture_output=True, check=True)
            openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-subj", "/CN=world-client", "-out", "client.csr", "-keyout", "client.key")
            (root / "client.ext").write_text("extendedKeyUsage=clientAuth\n")
            openssl("x509", "-req", "-in", "client.csr", "-days", "1", "-CA", "ca.pem", "-CAkey", "ca.key",
                    "-CAcreateserial", "-extfile", "client.ext", "-out", "client.pem")
            for proto in ("udp", "tcp"):
                yield "openvpn-" + proto, {"type":"openvpn", "proto":proto, "ca":ca,
                    "cert":(root / "client.pem").read_text(), "key":(root / "client.key").read_text(),
                    "data-ciphers":["AES-256-GCM"], "auth":"SHA256", "dev":"tun"}, {"proto":proto}, True
        return
    if args.extensions:
        yield from outer_variants(root, key)
        if args.awg:
            yield from awg_variants(args, enter)
        if args.wg:
            _, wg, _, _ = next(wireguard(args, enter))
            yield "wireguard-reserved", dict(wg, port=PORT, reserved=[11, 22, 33]), None, True
        return
    if args.wg:
        yield from wireguard(args, enter)
    for version in range(1, 6):
        node = dict(type="snell", version=version, psk=key)
        yield "snell" + str(version), node, dict(node, udp=version >= 3), version >= 3
    for mode in ["default", "unshaped"]:
        node = dict(type="snell", version=6, psk=key, mode=mode)
        yield "snell6-" + mode, node, dict(node, udp=True), True
    for mode in ["http", "tls"]:
        node = {"type": "snell", "version": 3, "psk": key, "obfs-opts": {"mode": mode, "host": "localhost"}}
        yield "snell-" + mode, node, dict(node, udp=True), True
    ss = {"type": "ss", "cipher": "aes-128-gcm", "password": key}
    for mode in ["http", "tls"]:
        opts = {"mode": mode, "host": "localhost"}
        node = dict(ss, plugin="obfs", **{"plugin-opts": opts})
        inbound = dict(ss, type="shadowsocks", udp=True, **{"simple-obfs": {"enable": True, "mode": mode}})
        yield "ss-" + mode, node, inbound, True
    if args.v2ray and args.sing_box:
        for tls in (False, True):
            for mux in (False, True):
                opts = dict(mode="websocket", tls=tls, mux=mux, host="localhost", path="/wire")
                if tls:
                    opts["ca-str"] = ca
                node = dict(ss, plugin="v2ray-plugin", **{"plugin-opts": opts})
                yield ("ss-wss" if tls else "ss-ws") + ("-mux" if mux else ""), node, node, True
    if args.ssr:
        for protocol, cipher, obfs in [
            ("origin", "aes-256-cfb", "plain"),
            ("auth_chain_a", "none", "plain"),
            ("auth_chain_b", "aes-128-cfb", "tls1.2_ticket_auth"),
            ("auth_aes128_md5", "rc4-md5", "random_head"),
            ("auth_aes128_md5", "aes-128-ctr", "http_simple"),
            ("auth_aes128_sha1", "chacha20-ietf", "http_post"),
            ("auth_sha1_v4", "aes-256-cfb", "plain"),
            ("auth_aes128_sha1", "aes-256-cfb", "tls1.2_ticket_auth"),
        ]:
            node = dict(type="ssr", protocol=protocol, cipher=cipher, password=key, obfs=obfs)
            if obfs != "plain":
                node["obfs-param"] = "localhost"
            yield "ssr-" + protocol + "-" + obfs, node, node, True
    for mode in ("quic", "native"):
        node = {"type": "tuic", "token": key, "udp-relay-mode": mode, "sni": "localhost",
                "alpn": ["h3"], "ca-str": ca}
        peer = {"type": "tuic", "token": [key], "certificate": "server.pem", "private-key": "server.key",
                "alpn": ["h3"], "max-udp-relay-packet-size": 1500}
        yield "tuic4-" + mode, node, peer, True


@asynccontextmanager
async def peer_service(args, root, enter, case, inbound):
    if case == "wireguard-reserved":
        proc = await asyncio.create_subprocess_exec(*enter, "python3", "-c", RESERVED_PEER, PEER, str(PORT),
                                                    stdout=subprocess.PIPE)
        try:
            assert await asyncio.wait_for(proc.stdout.readline(), 2) == b"ready\n"
            yield
        finally:
            await stop(proc)
        return
    if case == "awg15":
        proc = await asyncio.create_subprocess_exec(*enter, "python3", "-c", LEGACY_PEER, PEER, str(PORT),
                                                    stdout=subprocess.PIPE)
        try:
            assert await asyncio.wait_for(proc.stdout.readline(), 2) == b"ready\n"
            async with awg_peer(args.awg_legacy, enter, dict(inbound, listen_port=PORT+1)):
                yield
                assert await asyncio.wait_for(proc.stdout.readline(), 2) == b"retry\n"
                print("PASS awg15 I1/I2 then J1/J2/J3 on real retransmission", flush=True)
        finally:
            await stop(proc)
        return
    if case.startswith("awg"):
        async with awg_peer(args.awg, enter, inbound):
            yield
        return
    if case == "wireguard-dns":
        proc = await asyncio.create_subprocess_exec(*enter, "python3", "-c", DNS_PEER, WG_DNS, WG_IP, ORIGIN,
                                                    stdout=subprocess.PIPE)
        try:
            assert await asyncio.wait_for(proc.stdout.readline(), 2) == b"ready\n"
            yield
        except Exception:
            for name in ["wgpeer","wgdns"]:
                print(name,subprocess.check_output([*enter, args.wg, "show", name, "transfer"]).split()[-2:])
            raise
        finally:
            await stop(proc)
        return
    if inbound is None:
        yield
        return
    path = root / "inbound.json"
    if case == "easytier":
        config = inbound
        commands = [[args.easytier_peer]]
    elif case == "masque-h3":
        config = {}
        commands = [[args.masque_peer]]
    elif case.startswith("openvpn-"):
        config = inbound
        proto = "tcp-server" if inbound["proto"] == "tcp" else "udp"
        commands = [[args.openvpn, "--proto", proto, "--dev", "tun", "--topology", "subnet",
                     "--server", "10.77.98.0", "255.255.255.0", "--local", PEER, "--port", str(PORT),
                     "--ca","ca.pem","--cert","server.pem","--key","server.key","--dh","none",
                     "--disable-dco","--data-ciphers","AES-256-GCM","--auth","SHA256","--verb","3"]]
    elif case in ("ssh", "socks5-tls", "http-validated") or case.startswith("gost-relay"):
        config = inbound
        commands = [[args.client_peer, PEER + ":" + str(PORT)]]
    elif case.startswith("ss-ws"):
        opts = inbound["plugin-opts"]
        common = dict(type="shadowsocks", listen=PEER, method=inbound["cipher"], password=inbound["password"])
        config = {"inbounds": [dict(common, network="tcp", listen_port=PORT+2, tag="tcp"),
                               dict(common, network="udp", listen_port=PORT, tag="udp")]}
        plugin = [args.v2ray, "-server", "-localAddr", PEER, "-localPort", str(PORT),
                  "-remoteAddr", PEER, "-remotePort", str(PORT+2), "-host", "localhost", "-path", "/wire",
                  "-mux", "1" if opts["mux"] else "0"]
        if opts["tls"]:
            plugin += ["-tls", "-cert", "server.pem", "-key", "server.key"]
        commands = [[args.sing_box, "run", "-c", path], plugin]
    elif case.startswith("ssr-"):
        config = dict(server=PEER, server_port=PORT, method=inbound["cipher"], password=inbound["password"],
                      obfs=inbound["obfs"], protocol=inbound["protocol"], fast_open=False)
        # The legacy Python peer still uses the pre-Python 3.10 name.
        bootstrap = ("import collections,collections.abc,runpy,sys;"
                     "collections.MutableMapping=collections.abc.MutableMapping;"
                     "sys.argv[0]=sys.argv.pop(1);runpy.run_path(sys.argv[0],run_name='__main__')")
        # Only the isolated Python reference process needs OpenSSL 3 legacy RC4.
        legacy = root / "peer-openssl.cnf"
        legacy.write_text("openssl_conf=init\n[init]\nproviders=p\n[p]\ndefault=d\nlegacy=l\n"
                          "[d]\nactivate=1\n[l]\nactivate=1\n")
        commands = [["env", "OPENSSL_CONF=" + str(legacy), "python3", "-B", "-W", "ignore", "-c", bootstrap, args.ssr, "-c", path]]
    else:
        config = {"listeners": [dict(inbound, name="peer", listen=PEER, port=PORT)],
                  "mode": "rule", "log-level": "warning", "rules": ["MATCH,DIRECT"]}
        commands = [[args.mihomo, "-d", root, "-f", path]]
        if args.extensions:
            version = "TLSv1_2" if case.endswith(("shadow-tls1", "shadow-tls2", "restls12", "-tls12-pin")) else "TLSv1_3"
            tickets = ["tickets"] if case.endswith("tls3-pin") else []
            commands.insert(0, ["python3", "-c", COVER, PEER, str(PORT+10), version, *tickets])
    path.write_text(json.dumps(config))
    log = root / "server.log"
    with log.open("wb") as output:
        processes = []
        try:
            for cmd in commands:
                processes.append(await asyncio.create_subprocess_exec(
                    *enter, *cmd, cwd=root, stdin=subprocess.DEVNULL, stdout=output, stderr=output))
            await asyncio.sleep(2.5 if case=="easytier" else 1.2 if case.startswith("ssr-") else 0.4)
            assert all(p.returncode is None for p in processes), "reference server failed to start"
            yield
        except Exception:
            # Logs are confined to disposable test credentials.
            print(case, log.read_text(errors="replace")[-1250:], flush=True)
            raise
        finally:
            for proc in reversed(processes):
                await stop(proc)


async def half_close(port, host):
    status, rd, wr = await asyncio.wait_for(request(port, 25446, host), 7)
    try:
        assert status == 0
        data = os.urandom(4096)
        wr.write(data)
        await wr.drain()
        wr.write_eof()
        assert await asyncio.wait_for(rd.readexactly(4100), 3) == b"fin:" + data
        assert await asyncio.wait_for(rd.read(1), 3) == b""
    finally:
        wr.close()


async def greeting(port, host):
    status, rd, wr = await asyncio.wait_for(request(port, 25445, host), 7)
    try:
        assert status == 0, ("greeting status",status)
        line=await asyncio.wait_for(rd.readline(), 5)
        assert line == b"220 world ready\r\n", ("greeting length",len(line))
        await asyncio.wait_for(transfer(rd, wr, os.urandom(4000)), 5)
    finally:
        wr.close()


async def share(args, root, case, node):
    def encode(value):
        return base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
    peer = f"{PEER}:{PORT}"
    if case.startswith("ssr-"):
        auth = f"{peer}:{node['protocol']}:{node['cipher']}:{node['obfs']}:{encode(node['password'])}"
        uri = "ssr://" + encode(auth + "/?remarks=" + encode(case) + "&obfsparam=" + encode("localhost"))
    elif case.startswith("ss-"):
        auth = encode(node["cipher"] + ":" + node["password"])
        opts = node["plugin-opts"]
        if case.startswith("ss-ws"):
            plugin = "v2ray-plugin;mode=websocket;host=localhost;path=/wire;mux=" + str(int(opts["mux"]))
            if opts["tls"]:
                plugin += ";tls"
        elif node["plugin"] in ("shadow-tls", "restls", "jls"):
            plugin = node["plugin"] + "".join(
                f";{k}={int(v) if isinstance(v, bool) else v}" for k, v in opts.items())
        else:
            plugin = "obfs-local;obfs=" + opts["mode"] + ";obfs-host=localhost"
        uri = f"ss://{auth}@{peer}/?plugin={quote(plugin, safe='')}"
        if opts.get("tls"):
            uri += "&pinSHA256=" + certificate_pin(root)
        uri += "#" + case
    elif case.startswith("tuic4-"):
        uri = f"tuic://{node['token']}@{peer}?version=4&sni=localhost&alpn=h3&pinSHA256=" + certificate_pin(root)
        uri += "&udp_relay_mode=" + node["udp-relay-mode"] + "#" + case
    else:
        return
    # Import via the same render and candidate preparation commands as the device.
    base = root / ("links-" + case)
    base.mkdir(mode=0o700)
    folder = base / "profiles" / "home"
    folder.mkdir(parents=True)
    candidate = base / "candidate"
    candidate.mkdir(mode=0o700)
    source = base / "source"
    source.write_text(encode(uri))
    rendered = folder / "import-rendered.json"
    subprocess.run([args.core, "profile-v1", "render", source, rendered, "rule"],
                   check=True, timeout=5, stdout=subprocess.PIPE, cwd=root)
    subprocess.run([args.core, "native-prepare-v1", "prepare-candidate", folder, rendered, candidate],
                   check=True, timeout=5, stdout=subprocess.PIPE, cwd=root)
    boot = candidate / "boot.json"
    state = json.loads(boot.read_text())
    port = unused_port()
    state.update(listen=f"127.0.0.1:{port}", control_socket=str(root / "link.sock"))
    boot.write_text(json.dumps(state))
    async with child(args.core, [str(boot)], root, "shares", port):
        await greeting(port, ORIGIN)
    print("PASS IMPORT", case, "Base64, render, native candidate and echo", flush=True)


def certificate_pin(root):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert((root / "server.pem").read_text())).hexdigest()


async def check_rejection(args, root, case, doc, profile, boot, port):
    # Only one node, no DIRECT fallback. A rejected outer handshake must
    # never expose even one byte of the server-first greeting.
    item = doc["proxies"][1]
    field = "plugin-opts" if case.startswith("ss-") else "obfs-opts"
    opts = item[field]
    plugin = item.get("plugin", opts.get("mode"))
    if case.endswith("-ca"):
        override, reason = {"name-cert-verify": "wrong.invalid"}, "wrong name"
    elif (plugin == "shadow-tls" and opts.get("version") == 3 and "fingerprint" not in opts) or plugin == "jls":
        override, reason = {"password": secrets.token_hex(20)}, "bad password"
    else:
        override, reason = {"fingerprint": "ab" * 32, "skip-cert-verify": True}, "wrong pin"
    checks = [(override, reason)]
    if case.endswith("tls3-pin"):
        checks.append(({"password": secrets.token_hex(20)}, "correct pin with bad relay password"))
    if case.endswith("tls12-pin"):
        checks.append(({"strict-mode": True}, "strict TLS 1.3 with TLS 1.2 cover"))
    if case.endswith("-ca"):
        checks.append(({"fingerprint": "ab" * 32}, "trusted CA with wrong pin"))
    for override, reason in checks:
        invalid = dict(item, **{field: dict(opts, **override)})
        await reject_one(args, root, case, profile, boot, port, invalid, reason)


async def reject_one(args, root, case, profile, boot, port, invalid, reason):
    candidates = [invalid] + ([args.transit] if args.chained else [])
    profile.write_text(json.dumps({"proxies": candidates, "proxy-groups": [{"name": "Route", "type": "select", "proxies": ["Valid"]}], "rules": ["MATCH,Route"]}))
    count = root / "cover-count"
    before = count.stat().st_size if count.exists() else 0
    async with child(args.core, [str(boot)], root, case + "-negative", port):
        code, reader, writer = await asyncio.wait_for(request(port, 25445, ORIGIN), 7)
        try:
            if code == 0:
                try:
                    assert await asyncio.wait_for(reader.read(1), 6) == b""
                except ConnectionResetError:
                    pass
        finally:
            writer.close()
    if case.endswith(("-pin", "-ca")):
        assert count.stat().st_size == before + 1, "expected one live TLS handshake"
        reason += " after one live handshake attempt"
    print("PASS REJECT", case, reason, flush=True)


async def exercise(args, root, enter, lan, case, node, inbound, udp):
    node.update(name="Valid", udp=udp)
    if not case.startswith("wireguard") and case != "easytier":
        node.update(server=PEER, port=PORT)
    target = "wireguard.invalid" if case == "wireguard-dns" else ORIGIN
    def counters(interface):
        seen = subprocess.check_output([*enter, args.wg, "show", interface, "transfer"]).split()
        return [int(x) for x in seen[-2:]]
    if case.startswith("wireguard"):
        before = counters("wgpeer")
    doc = {"proxies": [{"name": "Bad", "type": "unknown", "server": PEER, "port": "invalid"}, node],
           "proxy-groups": [{"name": "Route", "type": "select", "proxies": ["Bad", "Valid", "DIRECT"]}],
           "rules": ["MATCH,Route"]}
    if args.chained:
        node["dialer-proxy"] = "Transit"
        if node["type"] in ("wg", "wireguard"):
            node.pop("mtu", None)  # exercise the chained tunnel default
        doc["proxy-groups"][0]["proxies"] = ["Valid", "Bad", "DIRECT"]
        doc["proxies"].append(args.transit)
    profile = root / "route.json"
    profile.write_text(json.dumps(doc))
    listen = unused_port()
    boot = root / "boot.json"
    settings = {"listen": f"127.0.0.1:{listen}", "connect_timeout_ms": 15000 if case in ("awg15","easytier") else 5000,
                "control_socket": str(root / "extended.sock"), "active": "test", "profiles": {"test": profile.name},
                "transparent_listen": ["127.0.0.1:25679", "[::1]:25679"], "transparent_udp": True}
    boot.write_text(json.dumps(settings))
    async with peer_service(args, root, enter, case, inbound):
        async with child(args.core, [str(boot)], root, case, listen):
            for attempt in range(args.repeat):
                size = 0
                code, rd, wr = await asyncio.wait_for(request(listen, 25444, target), 17 if case in ("awg15","easytier") else 7)
                try:
                    assert code == 0, code
                    for size in [37, 131072]:
                        await asyncio.wait_for(transfer(rd, wr, os.urandom(size)), 15 if case == "awg15" else 6)
                except Exception as exc:
                    exc.add_note(f"connection {attempt+1}, packet size {size}")
                    raise
                finally:
                    wr.close()
            print("PASS SOCKS", case, "37+131072 bytes x", args.repeat, flush=True)
            for _ in range(args.transparent_repeat):
                await transparent_echo(lan, case, udp)
            if args.additional_checks:
                for index in range(args.greeting_repeat):
                    try:
                        await greeting(listen, target)
                    except Exception as error:
                        error.add_note(f"server-first attempt {index+1}")
                        raise
                print("PASS SERVER-FIRST", case, "x", args.greeting_repeat, flush=True)
                if case.startswith("openvpn-") and not args.stop_after_greeting:
                    for _ in range(args.greeting_repeat):
                        await half_close(listen, target)
                    print("PASS HALF-CLOSE", case, "x", args.greeting_repeat, flush=True)
                if case.startswith(("wireguard", "awg")):
                    code, _, wr = await asyncio.wait_for(request(listen, 25444, "192.0.2.78"), 7)
                    wr.close()
                    assert code != 0
                    print("PASS REJECT", case, "outside allowed-ips", flush=True)
            if case.startswith("wireguard"):
                assert min(a-b for a, b in zip(counters("wgpeer"), before)) > 131072
                if case == "wireguard-dns":
                    assert min(counters("wgdns")) > 0
                    print("PASS WireGuard allowed-ips and independent DNS peer", flush=True)
                print("PASS WireGuard kernel peer byte counters", flush=True)

        if args.additional_checks and case == "ssh":
            other = root / "ssh-different"
            subprocess.run(["ssh-keygen", "-q", "-N", "", "-t", "ed25519", "-f", other], check=True)
            wrong_key = other.with_suffix(".pub").read_text().strip()
            assert wrong_key not in node["host-key"]
            await reject_one(args, root, case, profile, boot, listen,
                             {**node, "host-key": [wrong_key]}, "wrong host key")
        if args.additional_checks and case in ("socks5-tls", "gost-relay-tls"):
            await reject_one(args, root, case, profile, boot, listen,
                             {**node, "fingerprint": secrets.token_hex(32)}, "wrong certificate pin")
        if args.additional_checks and case == "http-validated":
            await reject_one(args, root, case, profile, boot, listen,
                             {**node, "headers":{"X-World-Test":"wrong"}}, "peer requires exact header")
        if args.additional_checks and not args.clients:
            if not args.chained:
                await share(args, root, case, node)
            if args.extensions and (case.startswith("ss-") or case.endswith(("-pin", "-ca"))):
                await check_rejection(args, root, case, doc, profile, boot, listen)


@asynccontextmanager
async def transit_peer(args, root, enter):
    if not args.chained:
        yield
        return
    assert args.sing_box
    args.transit = dict(name="Transit", type="ss", server=PEER, port=PORT+20, udp=True,
                        cipher="aes-128-gcm", password=secrets.token_hex(16))
    peer = dict(type="shadowsocks", listen=PEER, listen_port=PORT+20,
                method=args.transit["cipher"], password=args.transit["password"])
    config = root/"transit.json"
    config.write_text(json.dumps(dict(inbounds=[peer])))
    proc = await asyncio.create_subprocess_exec(*enter, args.sing_box, "run", "-c", config,
        cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        await asyncio.sleep(.25)
        assert proc.returncode is None
        yield
    finally:
        await stop(proc)


async def run(args, root, enter):
    certificates(root, "openssl")
    failures = []
    seen = set()
    sources = (PEER, ORIGIN, WG_IP) + (("10.77.98.2",) if args.openvpn else ())
    if args.masque_peer:
        sources += ("10.77.99.2",)
    async with transit_peer(args, root, enter), transparent_network(args, enter, sources) as lan:
        for case, node, inbound, udp in variants(args, root, enter):
            if args.cases and case not in args.cases:
                continue
            seen.add(case)
            try:
                await asyncio.wait_for(exercise(args, root, enter, lan, case, node, inbound, udp), 40)
            except Exception as error:
                failures.append(case)
                print("FAIL", case, repr(error), str(getattr(error, "__notes__", []))[-450:], flush=True)
    assert seen and not set(args.cases).difference(seen), "unknown test case"
    assert not failures, failures


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ["core", "nft", "mihomo", "wg", "awg", "awg-legacy", "v2ray", "sing-box", "ssr"]:
        parser.add_argument("--" + arg, type=lambda path: str(Path(path).resolve(strict=True)), required=arg in ("core", "nft", "mihomo"))
    parser.add_argument("--extensions", action="store_true")
    parser.add_argument("--clients", action="store_true")
    parser.add_argument("--chained", action="store_true", help="Add an isolated SS transit hop")
    parser.add_argument("--client-peer", type=lambda path: str(Path(path).resolve(strict=True)))
    parser.add_argument("--openvpn", type=lambda path: str(Path(path).resolve(strict=True)))
    parser.add_argument("--masque-peer", type=lambda path: str(Path(path).resolve(strict=True)))
    parser.add_argument("--easytier-peer", type=lambda path: str(Path(path).resolve(strict=True)))
    parser.add_argument("--additional-checks", action="store_true")
    parser.add_argument("--stop-after-greeting", action="store_true",
                        help="Stop immediately after the greeting echoes to exercise SIGTERM drain")
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--transparent-repeat", type=int, default=1)
    parser.add_argument("--greeting-repeat", type=int, default=1)
    parser.add_argument("--delay-ms", type=int, default=0, help="Delay each direction inside the isolated network")
    parser.add_argument("cases", nargs="*")
    args = parser.parse_args()
    assert args.repeat > 0 and args.transparent_repeat > 0 and args.greeting_repeat > 0
    assert 0 <= args.delay_ms <= 500
    with tempfile.TemporaryDirectory(prefix="world-protocols-") as folder, isolated_peer(1500) as enter:
        os.environ["WORLD_NETWORK_STATE_DIR"] = str(Path(folder) / "networks")
        if args.delay_ms:
            for namespace, iface in [([], "wc1"), (enter, "ws1")]:
                subprocess.run([*namespace, "tc", "qdisc", "add", "dev", iface, "root",
                                "netem", "delay", f"{args.delay_ms}ms"], check=True)
            print("NETEM delay per direction", args.delay_ms, "ms", flush=True)
        asyncio.run(run(args, Path(folder), enter))
