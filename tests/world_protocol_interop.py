"""Native World interop. Run with unshare -n -- python3 -B tests/world_protocol_interop.py --core ... --sing-box ..."""
import argparse
import asyncio
import base64
from contextlib import contextmanager, asynccontextmanager
import hashlib
import json
import ssl
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
import uuid

from world_core_hy2_smoke import SocksPeer, certificates, child, request, transfer, stop, echo, unused_port

if not __debug__:
    raise RuntimeError("test assertions must be enabled")

CLIENT = "10.77.83.1"
PEER = "10.77.83.2"


@contextmanager
def isolated_peer(mtu, *, lifetime=600):
    def net(*args):
        subprocess.run(args, check=True, timeout=5)

    # Do not touch the host's network or any pre-existing lab.
    assert os.readlink("/proc/self/ns/net") != os.readlink("/proc/1/ns/net")
    assert [n for _, n in socket.if_nameindex()] == ["lo"]
    guard = subprocess.Popen(["unshare", "--net", "--", "sleep", str(lifetime)])
    try:
        time.sleep(0.1)
        assert guard.poll() is None
        assert os.readlink("/proc/self/ns/net") != os.readlink(f"/proc/{guard.pid}/ns/net")
        enter = ["nsenter", "-t", str(guard.pid), "-n", "--"]
        net("ip", "link", "set", "lo", "up")
        net("ip", "link", "add", "wc1", "type", "veth", "peer", "name", "ws1", "netns", str(guard.pid))
        net("ip", "addr", "add", CLIENT + "/30", "dev", "wc1")
        net("ip", "link", "set", "wc1", "mtu", str(mtu), "up")
        net(*enter, "ip", "link", "set", "lo", "up")
        net(*enter, "ip", "addr", "add", PEER + "/30", "dev", "ws1")
        net(*enter, "ip", "link", "set", "ws1", "mtu", str(mtu), "up")
        for ns in [[], enter]:
            assert not subprocess.check_output(ns + ["ip", "route", "show", "default"])
        yield enter
    finally:
        guard.terminate()
        guard.wait()


# The origin is bound only in the remote peer namespace. The sender's
# namespace has a route to it through World. World itself has no route to it.
ORIGIN = "192.0.2.77"
TPROXY_PORT = 25679
ORIGIN_SERVER = """
import asyncio, sys

ip, *expected = sys.argv[1:]

class Echo(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        if addr[0] in expected:
            self.transport.sendto(data, addr)

async def echo(reader, writer):
    echoed = 0
    try:
        if writer.get_extra_info('peername')[0] not in expected:
            return
        if writer.get_extra_info('sockname')[1] == 25446:
            # A response that cannot arrive before the proxy propagates FIN.
            data = await reader.readexactly(4096)
            if await reader.read(1) == b"":
                writer.write(b"fin:" + data)
                await writer.drain()
            return
        if writer.get_extra_info('sockname')[1] == 25445:
            writer.write(b"220 world ready\\r\\n")
            await writer.drain()
        while data := await reader.read(16384):
            writer.write(data)
            await writer.drain()
            echoed += len(data)
    except ConnectionResetError:
        # The client separately verifies the exact reply. Log the closing
        # behavior of tunnel peers, including how much was sent before RST.
        print("ECHO RESET", echoed, "bytes", file=sys.stderr, flush=True)
    finally:
        writer.close()

async def run():
    await asyncio.get_running_loop().create_datagram_endpoint(Echo, local_addr=(ip, 25444))
    async with (await asyncio.start_server(echo, ip, 25444) as server,
                await asyncio.start_server(echo, ip, 25445),
                await asyncio.start_server(echo, ip, 25446)):
        print("ready", flush=True)
        await server.serve_forever()

asyncio.run(run())
"""

ORIGIN_CLIENT = """
import os, socket, sys
target = (sys.argv[1], 25444)
with socket.create_connection(target, timeout=7) as s:
    payload = os.urandom(32768)
    s.sendall(payload)
    out = bytearray()
    while len(out) < len(payload):
        part = s.recv(16384)
        assert part
        out.extend(part)
    assert out == payload
if sys.argv[2] == 'loss':
    # QUIC datagrams are unreliable. Measure delivery, without retrying or
    # relaxing the byte-for-byte check on any received datagram.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(0.4)
        successes = 0
        for index in range(24):
            payload = bytes([index]) + os.urandom(799)
            s.sendto(payload, target)
            try:
                reply, origin = s.recvfrom(65535)
            except socket.timeout:
                continue
            assert (reply, origin) == (payload, target)
            successes += 1
        assert successes > 0
        print("UDP delivered", successes, "of 24 with netem, no retries", flush=True)
if sys.argv[2] == 'udp':
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(7)
        for size in [5, 1250, 1024, 32]:
            payload = os.urandom(size)
            s.sendto(payload, target)
            assert s.recvfrom(65535) == (payload, target)
"""


@asynccontextmanager
async def transparent_network(args, enter, sources=(PEER,), origin=ORIGIN):
    if not args.nft:
        yield None
        return

    def net(*cmd):
        subprocess.run(cmd, timeout=5, check=True)

    # All rules are scoped to the empty, disposable namespace checked above.
    assert {name for _, name in socket.if_nameindex()} == {"lo", "wc1"}
    guard = await asyncio.create_subprocess_exec("unshare", "--net", "--", "sleep", "600")
    server = None
    try:
        await asyncio.sleep(0.1)
        assert guard.returncode is None
        assert os.readlink("/proc/self/ns/net") != os.readlink(f"/proc/{guard.pid}/ns/net")
        lan = ["nsenter", "-t", str(guard.pid), "-n", "--"]
        net("ip", "link", "add", "wc2", "type", "veth", "peer", "name", "lan", "netns", str(guard.pid))
        net("ip", "addr", "add", "10.77.84.1/30", "dev", "wc2")
        net("ip", "link", "set", "wc2", "up")
        net(*lan, "ip", "addr", "add", "10.77.84.2/30", "dev", "lan")
        net(*lan, "ip", "link", "set", "lan", "up")
        net(*lan, "ip", "route", "add", origin + "/32", "via", "10.77.84.1")
        if sources:
            net(*enter, "ip", "addr", "add", origin + "/32", "dev", "lo")
        net("ip", "rule", "add", "fwmark", "42", "lookup", "42")
        net("ip", "route", "add", "local", origin + "/32", "dev", "lo", "table", "42")
        net(args.nft, "add table ip interop")
        net(args.nft, "add chain ip interop input { type filter hook prerouting priority mangle; policy accept; }")
        for proto in ("tcp", "udp"):
            net(args.nft, f"add rule ip interop input iifname wc2 ip daddr {origin} {proto} dport 25444 "
                          f"tproxy to 127.0.0.1:{TPROXY_PORT} meta mark set 42 accept")
        assert subprocess.run(["ip", "route", "get", origin], capture_output=True).returncode != 0
        if sources:
            server = await asyncio.create_subprocess_exec(*enter, "python3", "-c", ORIGIN_SERVER, origin, *sources,
                                                          stdout=subprocess.PIPE)
            assert await asyncio.wait_for(server.stdout.readline(), 4) == b"ready\n"
        yield lan
    finally:
        if server:
            await stop(server)
        await stop(guard)


async def transparent_echo(lan, case, udp, loss=False, origin=ORIGIN):
    mode = ("loss" if loss else "udp") if udp else "tcp"
    proc = await asyncio.create_subprocess_exec(*lan, "python3", "-c", ORIGIN_CLIENT, origin, mode)
    try:
        assert await asyncio.wait_for(proc.wait(), 20) == 0, "transparent ingress failed"
        print("PASS TPROXY", case, "TCP+UDP" if udp else "TCP", flush=True)
    finally:
        await stop(proc)


def variants(root, brutal=False, clients=False):
    password = secrets.token_hex(16)
    uid = str(uuid.uuid4())
    ca = (root / "ca.pem").read_text()
    client_tls = {"tls": True, "sni": "localhost", "ca-str": ca}
    tls = {"enabled": True, "certificate_path": "server.pem", "key_path": "server.key"}
    auth = [{"name": "fixture", "password": password}]
    login = dict(username="example", password=password)
    if clients:
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert((root / "server.pem").read_text())).hexdigest()
        secure = {"sni": "localhost", "fingerprint": pin}
        yield "hysteria", {"type": "hysteria", "auth-str": password, "up": "30 Mbps",
                            "down": "20 Mbps", **secure}, dict(type="hysteria", up_mbps=30,
                            down_mbps=30, tls=tls, users=[dict(name="fixture", auth_str=password)])
        yield "anytls-utls", {"type": "anytls", "password": password,
                              "client-fingerprint": "chrome", **secure}, dict(type="anytls", tls=tls, users=auth)
        yield "ss-uot", {"type": "ss", "cipher": "aes-128-gcm", "password": password,
                         "udp-over-tcp": True, "udp-over-tcp-version": 2}, dict(
                             type="shadowsocks", method="aes-128-gcm", password=password)
        yield "http-headers", {"type":"http", "ip-version":"ipv4",
                               "headers":{"X-World-Test":"yes"}, **login}, dict(type="http", users=[login])
        yield "tuic-ip", {"type":"tuic", "ip":PEER, "uuid":uid, "password":password, "ca-str":ca,
                          "alpn":["h3"]}, dict(type="tuic", users=[dict(name="fixture", uuid=uid, password=password)],
                                              tls=dict(tls, alpn=["h3"]))
        yield "hy2-windows", {"type":"hysteria2", "password":password, "up":"20 Mbps","down":"20 Mbps",
                "initial-stream-receive-window": 1048576, "max-stream-receive-window": 4194304,
                "initial-connection-receive-window": 2097152, "max-connection-receive-window": 8388608,
                "udp-mtu": 1350, "handshake-timeout": 5000, **secure}, dict(type="hysteria2",tls=tls,users=auth)
        yield "naive", {"type":"naive", "protocol":"https", "sni":"localhost","ca":ca,
                        "udp-over-tcp":True, "udp-over-tcp-version":2, **login}, dict(type="naive",tls=tls,users=[login])
        return
    for kind in ("socks5", "http", "https", "http-tls"):
        secure = kind in ("https", "http-tls")
        server = dict(type="socks" if kind=="socks5" else "http", users=[login])
        if secure:
            server["tls"] = tls
        yield kind, dict(type="http" if kind == "http-tls" else kind, **login, **(client_tls if secure else {})), server
    for cipher in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
                   "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"]:
        size = 16 if "aes-128" in cipher else 32
        key = password if not cipher.startswith("2022") else base64.b64encode(os.urandom(size)).decode()
        yield cipher, dict(type="ss", cipher=cipher, password=key), dict(type="shadowsocks", method=cipher, password=key)
    for net in ["tcp", "ws", "grpc"]:
        opts, transport = {}, {}
        if net == "ws":
            opts = {"network": net, "ws-opts": {"path": "/wire", "headers": {"Host": "localhost"}}}
            transport = {"transport": {"type": net, "path": "/wire"}}
        if net == "grpc":
            opts = {"network": net, "grpc-opts": {"grpc-service-name": "wire"}}
            transport = {"transport": {"type": net, "service_name": "wire"}}
        for proto in ["vless", "vmess", "trojan"]:
            info = dict(password=password) if proto == "trojan" else dict(uuid=uid)
            node = dict(type=proto, **info, **opts, **client_tls)
            if proto != "trojan":
                node["servername"] = node.pop("sni")
            if proto == "vmess":
                node.update(cipher="auto", alterId=0)
            yield proto + "-" + net, node, dict(type=proto, tls=tls, users=[dict(name="fixture", **info)], **transport)
        if net == "tcp":
            for proto in ["vless", "vmess"]:
                cfg = {"type": proto, "uuid": uid, "packet-encoding": "xudp", **client_tls}
                cfg["servername"] = cfg.pop("sni")
                if proto == "vmess":
                    cfg.update(cipher="auto", alterId=0)
                yield proto+"-xudp", cfg, dict(
                    type=proto, tls=tls, users=[dict(name="fixture", uuid=uid)])
    for cipher in ["aes-128-gcm", "chacha20-poly1305"]:
        cfg = dict(type="vmess", uuid=uid, cipher=cipher, alterId=0, **client_tls)
        cfg["servername"] = cfg.pop("sni")
        cfg["authenticated-length"] = True
        yield "vmess-" + cipher, cfg, dict(type="vmess", tls=tls, users=[dict(name="fixture", uuid=uid)])
    for obfs in [False, True]:
        cfg = {"type": "hysteria2", "password": password, "up": "30 Mbps", "down": 20, **client_tls}
        peer = dict(type="hysteria2", tls=tls, users=auth)
        if obfs:
            key = secrets.token_hex(10)
            peer["obfs"] = dict(type="salamander", password=key)
            cfg.update({"obfs": "salamander", "obfs-password": key})
        yield ("salaman-hop" if obfs else "hy2"), cfg, peer
        if not obfs:
            yield "hy2-alias", dict(cfg, type="HY2"), dict(peer)
    if brutal:
        for case, up, cap in [("brutal-client", 2, 10), ("brutal-peer", 12, 2), ("brutal-fixed", 2, 10)]:
            node = {"type": "hysteria2", "password": password, "up": up, "down": 20, **client_tls}
            if case == "brutal-fixed":
                node["disable-loss-compensation"] = True
            yield case, node, dict(
                type="hysteria2", tls=tls, users=auth, up_mbps=50, down_mbps=cap)
    yield "anytls", dict(type="anytls", password=password, **client_tls), dict(type="anytls", users=auth, tls=tls)
    yield "tuic", dict(type="tuic", uuid=uid, password=password, alpn=["h3"], **client_tls), dict(
        type="tuic", users=[dict(name="fixture", uuid=uid, password=password)], tls=dict(tls, alpn=["h3"]))


    yield "tuic-stream", {"type":"tuic", "uuid":uid, "password":password, "udp-relay-mode":"quic", **client_tls}, dict(
        type="tuic", users=[dict(name="fixture", uuid=uid, password=password)], tls=dict(tls, alpn=["h3"]))


async def udp_roundtrip(binary, profile, case, large):
    class Endpoint(asyncio.DatagramProtocol):
        def __init__(self):
            self.sources = []

        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, data, addr):
            self.sources.append(addr[0])
            self.transport.sendto(data, addr)

    transport, server = await asyncio.get_running_loop().create_datagram_endpoint(Endpoint, local_addr=(CLIENT, 0))
    try:
        port = transport.get_extra_info("sockname")[1]
        env = dict(os.environ, WORLD_FIXTURE_CONFIG=str(profile), WORLD_FIXTURE_TARGET=f"{CLIENT}:{port}")
        if large:
            env["WORLD_FIXTURE_LARGE"] = "1"
        proc = await asyncio.create_subprocess_exec(binary, "--ignored", "--exact", "udp_route::tests::native_protocol_matrix",
                                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
        out, _ = await proc.communicate()
        assert proc.returncode == 0 and b"1 passed" in out, out.decode()[-680:]
        assert server.sources == [PEER] * 4, server.sources
        print("PASS UDP", case, "verified", [5, 1250, 3600 if large else 1024, 32], flush=True)
    finally:
        transport.close()


async def compare(binary, root, case, profile, target, sources):
    # Same server, CA, target and data. A config check alone is not a successful dial.
    for mixed in [False, True]:
        tag = "mixed" if mixed else "single"
        home = root / (case + tag)
        home.mkdir()
        proxies = profile["proxies"] if mixed else profile["proxies"][1:]
        group = {"name": "Route", "type": "select", "proxies": [n["name"] for n in proxies] + ["DIRECT"]}
        listen = unused_port()
        config = {"socks-port": listen, "mode": "rule", "log-level": "error",
                  "proxies": proxies, "proxy-groups": [group], "rules": ["MATCH,Route"]}
        file = home / "config.yaml"
        file.write_text(json.dumps(config))
        before = len(sources)
        label = "MIHOMO " + tag + " " + case
        env = dict(os.environ, SSL_CERT_FILE=str(root / "ca.pem"))
        proc = await asyncio.create_subprocess_exec(binary, "-d", home, "-f", file,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
        try:
            for _ in range(60):
                if proc.returncode is not None:
                    print(label, "START-REJECT", flush=True)
                    break
                try:
                    code, rd, wr = await asyncio.wait_for(request(listen, target, CLIENT), 4)
                except ConnectionRefusedError:
                    await asyncio.sleep(0.04)
                    continue
                try:
                    assert code == 0
                    for size in [32, 128 * 1024]:
                        await asyncio.wait_for(transfer(rd, wr, os.urandom(size)), 4)
                    assert sources[before:] == [PEER]
                    print(label, "PASS", flush=True)
                finally:
                    wr.close()
                break
            else:
                print(label, "START-TIMEOUT", flush=True)
        except (OSError, EOFError, AssertionError, ValueError, asyncio.TimeoutError):
            print(label, "NO-ECHO", flush=True)
        finally:
            await stop(proc)


async def hy2_checks(core, root, node, target, sources):
    """Verify the real import path, TLS pin, authentication, and a protected two-hop exit."""
    server = ssl.PEM_cert_to_DER_cert((root / "server.pem").read_text())
    pin = hashlib.sha256(server).hexdigest()
    uri = f"hy2://{node['password']}@{PEER}:24443?sni=localhost&pinSHA256={pin}#Example"
    source = root / "import.txt"
    source.write_bytes(base64.urlsafe_b64encode(uri.encode()).rstrip(b"="))
    folder = root / "profiles" / "home"
    folder.mkdir(mode=0o700, parents=True)
    out = root / "prepared"
    out.mkdir(mode=0o700)
    rendered = folder / "import-rendered.json"
    subprocess.run([core, "profile-v1", "render", source, rendered, "rule"], cwd=root, check=True, timeout=5, stdout=subprocess.PIPE)

    subprocess.run([core, "native-prepare-v1", "prepare-candidate", folder, rendered, out],
                   cwd=root, check=True, timeout=5)
    prepared = json.loads((out / "boot.json").read_text())

    @asynccontextmanager
    async def client(label, document):
        file = root / (label + ".yaml")
        file.write_text(json.dumps(document))
        port = unused_port()
        boot = root / (label + ".json")
        settings = prepared if label == "share" else {"profiles": {"test": file.name}, "active": "test"}
        settings.update({"listen": f"127.0.0.1:{port}", "connect_timeout_ms": 3500,
                         "control_socket": str(root / (label + ".sock"))})
        boot.write_text(json.dumps(settings))
        async with child(core, [str(boot)], root, label, port):
            yield port

    before = len(sources)
    async with client("share", json.loads(rendered.read_text())) as port:
        code, rd, wr = await asyncio.wait_for(request(port, target, CLIENT), 6)
        try:
            assert code == 0
            await asyncio.wait_for(transfer(rd, wr, os.urandom(32768)), 6)
            assert sources[before:] == [PEER]
        finally:
            wr.close()
    print("PASS EXTRA HY2 Base64 URI, pin, native render, candidate preparation and echo", flush=True)

    for label, override in [("wrong-pin", {"fingerprint": "ab" * 32, "skip-cert-verify": True}),
                            ("wrong-host", {"sni": "wrong.invalid"}),
                            ("wrong-auth", {"password": secrets.token_hex(20)})]:
        before = len(sources)
        bad = dict(node, **override)
        doc = {"proxies": [bad], "proxy-groups": [
            {"name": "Route", "type": "select", "proxies": ["Test", "DIRECT"]}], "rules": ["MATCH,Route"]}
        async with client(label, doc) as port:
            code, _, wr = await asyncio.wait_for(request(port, target, CLIENT), 7)
            wr.close()
            assert code != 0 and len(sources) == before
        print("PASS EXTRA HY2", label, "refused without DIRECT", flush=True)

    # The SOCKS fixture dials only a loopback target on the client side.
    # The HY2 namespace must reach it, and cannot reach that target itself.
    hops, exits = [], []
    relay_writers = []

    async def landed(reader, writer):
        relay_writers.append(writer)
        exits.append(writer.get_extra_info("peername")[0])
        try:
            await echo(reader, writer)
        finally:
            writer.close()

    async with await asyncio.start_server(landed, "127.0.0.1", 0) as end:
        destination = end.sockets[0].getsockname()[1]
        secret = secrets.token_hex(12)
        socks = SocksPeer([destination], (b"account", secret.encode()), (CLIENT,))

        async def tap(reader, writer):
            relay_writers.append(writer)
            hops.append(writer.get_extra_info("peername")[0])
            try:
                await socks.serve_socks(reader, writer)
            finally:
                writer.close()

        async with await asyncio.start_server(tap, CLIENT, 0) as server:
            landing = {"name": "Exit", "type": "socks5", "username": "account", "password": secret,
                       "server": CLIENT, "port": server.sockets[0].getsockname()[1], "dialer-proxy": "Test"}
            doc = {"proxies": [node, landing], "rules": ["MATCH,Exit"]}
            async with client("two-hop", doc) as port:
                code, rd, wr = await asyncio.wait_for(request(port, destination, CLIENT), 7)
                try:
                    assert code == 0
                    await asyncio.wait_for(transfer(rd, wr, os.urandom(65536)), 6)
                    assert hops == [PEER] and socks.targets == [(CLIENT, destination)] and exits == ["127.0.0.1"]
                finally:
                    wr.close()
                    for writer in relay_writers:
                        writer.close()
    print("PASS EXTRA HY2 authenticated SOCKS5 chain, verified both hops", flush=True)


def check_brutal_feedback(path, case, loss, reorder=False):
    """Recompute each connection's rolling totals independently from real QUIC feedback."""
    windows = {}
    count = acked = lost = compensated = 0
    late = max_eighths = 0
    trace = []
    for line in path.read_text().splitlines():
        if line.startswith(("brutal-pacing ", "brutal-gate ")):
            trace.append(line)
            continue
        if line.startswith("brutal-reorder "):
            _, n, by_packet, eighths = line.split()
            assert by_packet == "false" and int(eighths) in (1, 2, 4, 8)
            late += int(n)
            max_eighths = max(max_eighths, int(eighths))
            continue
        if not line.startswith("brutal-feedback "):
            continue
        ident, now, a, l, total_a, total_l, target, paced, rtt, mtu, window = map(int, line.split()[1:])
        history = windows.setdefault(ident, [])
        history.append((now, a, l))
        history[:] = [row for row in history if row[0] > now - 5]
        assert total_a == sum(row[1] for row in history)
        assert total_l == sum(row[2] for row in history)
        n = total_a + total_l
        delivery = max(0.8, total_a / n) if n >= 50 and case != "brutal-fixed" else 1.0
        assert target == 250000 and paced == int(target / delivery)
        expected = max(mtu, int(target * (rtt / 1e9) * 2 / delivery)) if rtt else 10240
        assert window == expected, (window, expected)
        trace.append(line)
        count += 1
        acked += a
        lost += l
        compensated += paced > target
    if os.getenv("WORLD_TEST_FEEDBACK_DIR"):
        dest = Path(os.environ["WORLD_TEST_FEEDBACK_DIR"]) / (case + ".txt")
        dest.write_text("\n".join(trace) + "\n")
    assert acked > 50 and (not loss or lost)
    if reorder:
        assert late > 0, "no spurious loss observed with netem reordering"
        print("PASS REORDER", case, "late", late, "max eighths", max_eighths, flush=True)
    if case == "brutal-fixed":
        assert compensated == 0
    elif loss:
        assert compensated
    print("PASS FEEDBACK", case, "batches", count, "acked", acked, "lost", lost,
          "compensated batches", compensated, flush=True)


async def exercise(args, root, enter, lan, case, node, inbound):
    udp = case not in ("http", "https", "http-tls", "http-headers", "ssh")
    port = 24443
    node.update(name="Test", server="localhost" if case == "tuic-ip" else PEER, port=port, udp=True)
    inbound.update(listen=PEER, listen_port=port)
    ref = dict(inbounds=[inbound], outbounds=[dict(type="direct", tag="fixture", inet4_bind_address=PEER)],
               route=dict(final="fixture"))
    (root / "ref.json").write_text(json.dumps(ref))
    sources, writers = [], []
    relays = []

    async def accept(reader, writer):
        writers.append(writer)
        sources.append(writer.get_extra_info("peername")[0])
        try:
            await echo(reader, writer)
        finally:
            writer.close()

    @asynccontextmanager
    async def echo_service():
        # A QUIC peer can hold streams open until the remote idle timeout
        # even after the test client exits. Close accepted sockets explicitly.
        async with await asyncio.start_server(accept, CLIENT, 0) as origin:
            try:
                yield origin
            finally:
                for writer in writers:
                    writer.close()

    if case == "salaman-hop":
        # Forward to the same server from two different ports on its side.
        node.update({"ports": "24444,24445", "hop-interval": 1})
        script = """import socket, select, sys
listeners = [socket.socket(socket.AF_INET,socket.SOCK_DGRAM) for _ in range(2)]
for i,s in enumerate(listeners): s.bind((sys.argv[1],24444+i))
origin=(sys.argv[1],24443)
clients={}
while True:
    for s in select.select(listeners,[],[])[0]:
        data,addr=s.recvfrom(65535)
        if addr==origin:
            if s in clients: s.sendto(data,clients[s])
        else:
            clients[s]=addr
            print(s.getsockname()[1],flush=True)
            s.sendto(data,origin)
"""
        with (root / "ports").open("w") as out:
            relays.append(await asyncio.create_subprocess_exec(*enter, "python3", "-c", script, PEER, stdout=out))
    with (root / "peer.log").open("wb") as log:
        command = [args.hysteria] if args.hysteria and case.startswith("brutal-") else [
            args.sing_box, "run", "-c", "ref.json"]
        proc = await asyncio.create_subprocess_exec(*enter, *command,
                                                     cwd=root, stdout=log, stderr=log)
        try:
            await asyncio.sleep(0.24)
            assert proc.returncode is None
            async with echo_service() as origin:
                target = origin.sockets[0].getsockname()[1]
                for attempt, mixed in enumerate([False, True] if args.mihomo else [True]):
                    key = case + str(attempt)
                    # A rejected first entry must not break a fresh default.
                    bad = {"name": "Bad", "type": "unknown", "port": "broken", "server": PEER}
                    profile = {"proxies": [bad, node], "proxy-groups": [
                        {"name": "Route", "type": "select", "proxies": ["Bad", "Test", "DIRECT"]}],
                        "rules": ["MATCH,Route"]}
                    if not mixed:
                        profile["proxies"] = [node]
                        profile["proxy-groups"][0]["proxies"] = ["Test", "DIRECT"]
                    path = root / (key + ".yaml")
                    path.write_text(json.dumps(profile))
                    runtime = root / (key + ".json")
                    listen = unused_port()
                    settings = {"listen": f"127.0.0.1:{listen}", "connect_timeout_ms": 4000,
                                "control_socket": str(root / (key + ".sock")),
                                "profiles": {"test": path.name}, "active": "test"}
                    if lan and mixed:
                        settings.update(transparent_listen=[f"127.0.0.1:{TPROXY_PORT}", f"[::1]:{TPROXY_PORT}"],
                                        transparent_udp=True)
                    runtime.write_text(json.dumps(settings))
                    if case == "salaman-hop":
                        offset = (root / "ports").stat().st_size
                    async with child(args.core, [str(runtime)], root, key, listen):
                        code, rd, wr = await asyncio.wait_for(request(listen, target, CLIENT), 6)
                        try:
                            assert code == 0, (case, code)
                            for size in [32, 128 * 1024]:
                                await asyncio.wait_for(transfer(rd, wr, os.urandom(size)), 6)
                            if case.startswith("brutal-"):
                                payload = os.urandom((1536 if args.long_brutal else 512) * 1024)
                                start = time.monotonic()
                                await asyncio.wait_for(transfer(rd, wr, payload), 16 if args.long_brutal else 9)
                                elapsed = time.monotonic() - start
                                rate = len(payload) * 8 / elapsed / 1e6
                                print("RATE", case, round(rate, 3), "Mbps, effective cap 2 Mbps", flush=True)
                                assert 0.9 < rate < 2.25, rate
                            if case == "salaman-hop":
                                await asyncio.sleep(1.15)
                                await asyncio.wait_for(transfer(rd, wr, os.urandom(1024)), 5)
                                assert set((root / "ports").read_text()[offset:].split()) == {"24444", "24445"}
                            assert sources == [PEER] * (attempt + 1), (case, sources)
                        finally:
                            wr.close()
                        if lan and mixed:
                            # Unreliable QUIC datagrams can be lost by design under netem.
                            await transparent_echo(lan, case, udp, args.loss)
                    if case.startswith("brutal-") and os.getenv("WORLD_TEST_BRUTAL_FEEDBACK"):
                        check_brutal_feedback(root / (key + ".log"), case, args.loss, args.reorder)
                    print("PASS TCP", case, "mixed" if mixed else "single", "verified peer and echo", flush=True)
                if case == "hy2":
                    await hy2_checks(args.core, root, node, target, sources)
                if args.mihomo:
                    await compare(args.mihomo, root, case, profile, target, sources)
                if args.udp_tests and udp:
                    large = args.mtu >= 4096 or node["type"] not in ("ss","socks5")
                    await udp_roundtrip(args.udp_tests, path, case, large)
        except Exception:
            print("Peer exited with", proc.returncode)
            raise
        finally:
            await stop(proc)
            for relay in relays:
                await stop(relay)


async def run(args, root, enter):
    async with transparent_network(args, enter) as lan:
        await suite(args, root, enter, lan)


async def suite(args, root, enter, lan):
    certificates(root, "openssl")
    errors = []
    checked = set()
    for case, node, server in variants(root, args.brutal, args.clients):
        if args.cases and case not in args.cases:
            continue
        checked.add(case)
        try:
            await asyncio.wait_for(exercise(args, root, enter, lan, case, node, server), 70)
        except Exception as exc:
            errors.append(case)
            print("FAIL", case, repr(exc), getattr(exc, "__notes__", []), flush=True)
    assert checked and not set(args.cases).difference(checked), "unknown test case"
    assert not errors, errors


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("core", "sing-box"):
        parser.add_argument("--" + arg, type=lambda p: str(Path(p).resolve(strict=True)), required=True)
    parser.add_argument("--nft", type=lambda p: str(Path(p).resolve(strict=True)),
                        help="Enable production TCP and UDP TPROXY ingress with a third LAN namespace")
    parser.add_argument("--mihomo", type=lambda p: str(Path(p).resolve(strict=True)))
    parser.add_argument("--udp-tests", type=lambda p: str(Path(p).resolve(strict=True)))
    parser.add_argument("--hysteria", type=lambda p: str(Path(p).resolve(strict=True)),
                        help="Use the official Hysteria server library fixture for the Brutal tests")
    parser.add_argument("--brutal", action="store_true")
    parser.add_argument("--clients", action="store_true", help="Additional statically linked client cases")
    parser.add_argument("--long-brutal", action="store_true", help="Cross the five-second feedback window")
    parser.add_argument("--loss", action="store_true", help="Exercise QUIC with delay and 3% loss in the disposable namespace")
    parser.add_argument("--reorder", action="store_true", help="Reorder outgoing packets in the disposable namespace")
    parser.add_argument("--mtu", type=int, default=1500)
    parser.add_argument("cases", nargs="*")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="world-interop-") as temp, isolated_peer(args.mtu) as namespace:
        if args.loss or args.reorder:
            subprocess.run(["tc", "qdisc", "add", "dev", "wc1", "root", "netem",
                            "delay", "12ms" if args.reorder else "8ms",
                            *(["loss", "3%"] if args.loss else []),
                            *(["reorder", "35%", "50%"] if args.reorder else [])], check=True)
        asyncio.run(run(args, Path(temp), namespace))
        if args.loss or args.reorder:
            subprocess.run(["tc", "-s", "qdisc", "show", "dev", "wc1"], check=True)
