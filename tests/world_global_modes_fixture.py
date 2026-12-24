"""Exercise World mode routing in a NIC-less Linux network namespace.

Usage: sudo python3 world_global_modes_fixture.py /path/to/world-core
       sudo python3 world_global_modes_fixture.py /path/to/world-core --ingress transparent

Requires Python 3.11+, Linux iproute2, util-linux and OpenSSL.
Transparent ingress also requires nftables and kernel TPROXY support.
All peers, targets and credentials are generated for this fixture.
"""

import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import json
from pathlib import Path
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import time

LOOPBACK = "127.0.0.1"
PASSWORD = "fixture-only"
FRONT = "203.0.113.21"
LANDING = "203.0.113.22"
DOT_ORIGIN = "203.0.113.23"
DIRECT_PEER, FRONT_PEER, LANDING_PEER = "127.0.0.1", "127.0.0.2", "127.0.0.3"
ORIGINS = {
    "domestic-a": "203.0.113.20",
    "domestic-b": "198.51.100.20",
    "international": "192.0.2.20",
    "unmatched": "192.0.2.21",
}
FRONT_NAME = "前置"
LANDING_NAME = "两跳"
ROUTE_GROUP = "规则路径"
LANDING_GROUP = "落地ip"
ALL = "全部"


def read_exact(sock, length):
    chunks = bytearray()
    while len(chunks) < length:
        data = sock.recv(length - len(chunks))
        if not data:
            raise EOFError(f"expected {length} bytes, received {len(chunks)}")
        chunks.extend(data)
    return bytes(chunks)


class Server(socketserver.ThreadingTCPServer):
    """Capture server-side handshake errors for verification."""

    daemon_threads = True
    def __init__(self, address, handler):
        super().__init__(address, handler)
        self.events = []
        self.errors = []

    def start(self):
        Thread(target=self.serve_forever, daemon=True).start()

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        self.errors.append(f"{client_address}: {exc!r}")


@contextmanager
def serve(address, handler):
    with Server((address, 0), handler) as server:
        server.start()
        try:
            yield server
        finally:
            server.shutdown()
            if server.errors:
                raise AssertionError(server.errors)


class Origin(socketserver.StreamRequestHandler):
    def handle(self):
        for line in self.rfile:
            label = line.decode().strip()
            peer, port = self.client_address
            event = {"label": label, "peer": peer, "peerPort": port,
                     "origin": self.request.getsockname()[0]}
            self.server.events.append(event)
            self.wfile.write((json.dumps(event) + "\n").encode())


def relay(source, client, target):
    with socket.create_connection(target, timeout=5, source_address=(source, 0)) as upstream:
        def copy(reader, writer):
            try:
                while data := reader.recv(32768):
                    writer.sendall(data)
                writer.shutdown(socket.SHUT_WR)
            except (ConnectionError, OSError):
                pass

        thread = Thread(target=copy, args=(client, upstream), daemon=True)
        thread.start()
        copy(upstream, client)
        thread.join(6)
        if thread.is_alive():
            raise TimeoutError("fixture relay did not finish")


def read_target(sock):
    address = socket.inet_ntoa(read_exact(sock, 4))
    return address, struct.unpack("!H", read_exact(sock, 2))[0]


class Trojan(socketserver.BaseRequestHandler):
    def handle(self):
        with self.server.tls.wrap_socket(self.request, server_side=True) as client:
            password = hashlib.sha224(PASSWORD.encode()).hexdigest().encode()
            assert read_exact(client, 56) == password
            assert read_exact(client, 4) == b"\r\n\x01\x01"
            target = read_target(client)
            assert target in self.server.allowed and read_exact(client, 2) == b"\r\n", target
            self.server.events.append({"target": target, "peer": self.client_address[0]})
            relay(FRONT_PEER, client, target)


class SocksLanding(socketserver.BaseRequestHandler):
    def handle(self):
        client = self.request
        version, count = read_exact(client, 2)
        assert version == 5 and 0 in read_exact(client, count)
        client.sendall(b"\x05\x00")
        assert read_exact(client, 4) == b"\x05\x01\x00\x01"
        target = read_target(client)
        assert target in self.server.allowed, target
        self.server.events.append({"target": target, "peer": self.client_address[0]})
        client.sendall(b"\x05\x00\x00\x01" + bytes(6))
        relay(LANDING_PEER, client, target)


class DoTObserver(socketserver.BaseRequestHandler):
    def handle(self):
        # Observe the real TLS hop without trusting a fixture certificate in the core.
        # Closing after ClientHello deliberately makes the DNS request fail.
        self.request.settimeout(3)
        header = read_exact(self.request, 5)
        assert header[:2] == b"\x16\x03", header
        payload = read_exact(self.request, int.from_bytes(header[3:5], "big"))
        assert payload[0] == 1, payload[0]
        self.server.events.append({"peer": self.client_address[0]})


def dns_transport(dns_port):
    query = b"\xfa\xce\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    query += b"\x0bdns-fixture\x07example\x00\x00\x01\x00\x01"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(5)
        client.connect((LOOPBACK, dns_port))
        client.send(query)
        answer = client.recv(512)
    assert answer[:2] == query[:2] and answer[2] & 0x80, answer
    return answer[3] & 0x0f


def new_flow(socks_port, target):
    client = socket.create_connection((LOOPBACK, socks_port), timeout=5)
    try:
        client.sendall(b"\x05\x01\x00")
        assert read_exact(client, 2) == b"\x05\x00"
        address, port = target
        client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(address) + struct.pack("!H", port))
        header = read_exact(client, 4)
        assert header[:3] == b"\x05\x00\x00", (target, header)
        read_exact(client, {1: 4, 4: 16}[header[3]] + 2)
        return client
    except BaseException:
        client.close()
        raise


def read_origin(client, label):
    client.sendall((label + "\n").encode())
    with client.makefile("rb") as stream:
        return json.loads(stream.readline())


def transparent_client(address, port, label):
    with socket.create_connection((address, port), timeout=5) as client:
        event = read_origin(client, label)
        print(json.dumps({"origin": event, "client": client.getsockname()}), flush=True)
        # Keep the flow open until the controller has reported the same connection.
        sys.stdin.read(1)


@contextmanager
def open_probe(transparent, socks_port, target, label):
    if transparent is None:
        with new_flow(socks_port, target) as client:
            yield read_origin(client, label), client.getsockname()
        return
    command = [
        *transparent["inside"], sys.executable, str(Path(__file__).resolve()),
        "--transparent-client", target[0], str(target[1]), label,
    ]
    with subprocess.Popen(command, text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as process:
        try:
            response = json.loads(process.stdout.readline())
            yield response["origin"], response["client"]
        finally:
            process.stdin.close()
            try:
                result = process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise
            if result:
                raise subprocess.CalledProcessError(result, command)


def stop(process):
    if process.poll() is None:
        process.terminate()
        process.wait(timeout=5)


@contextmanager
def transparent_ingress(origins, nft, loader):
    # The caller is already in an isolated network namespace. The client starts
    # in a second anonymous one. Neither namespace has an outside interface.
    with subprocess.Popen(["unshare", "--net", "--", "sleep", "600"]) as process:
        try:
            inside = ["nsenter", "--target", str(process.pid), "--net", "--"]
            host_ns = Path("/proc/self/ns/net").readlink()
            deadline = time.monotonic() + 3
            while Path(f"/proc/{process.pid}/ns/net").readlink() == host_ns:
                if process.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("isolated client namespace did not start")
                time.sleep(0.02)

            def ip(*args, prefix=()):
                subprocess.run([*prefix, "ip", *args], check=True)

            assert subprocess.check_output([*inside,"ip","-brief","link"], text=True).split()[0] == "lo"
            ip("link","add","fixture-lan","type","veth","peer","name","fixture-client")
            ip("link","set","fixture-client","netns",str(process.pid))
            ip("address","add","10.77.42.1/24","dev","fixture-lan")
            ip("link","set","fixture-lan","up")
            ip("link","set","lo","up",prefix=inside)
            ip("address","add","10.77.42.2/24","dev","fixture-client",prefix=inside)
            ip("link","set","fixture-client","up",prefix=inside)
            for address in ORIGINS.values():
                ip("route","add",f"{address}/32","via","10.77.42.1",prefix=inside)
            ip("rule","add","iif","fixture-lan","fwmark","0x1","lookup","120")
            ip("route","add","local","0.0.0.0/0","dev","lo","table","120")

            with socket.socket() as listener:
                listener.bind((LOOPBACK,0))
                tproxy_port = listener.getsockname()[1]
            targets = ", ".join(ORIGINS.values())
            ports = ", ".join(str(listening_port(server)) for server in origins.values())
            rules = (
                "table ip world_fixture {\n"
                "chain capture {\n"
                "type filter hook prerouting priority mangle;\n"
                f'iifname "fixture-lan" ip saddr 10.77.42.2 ip daddr {{ {targets} }} '
                f"tcp dport {{ {ports} }} meta mark set 0x1 "
                f"tproxy to 127.0.0.1:{tproxy_port} counter accept;\n"
                "}\n}\n"
            )
            command = [nft] if loader is None else [loader, "--library-path", str(Path(nft).parent), nft]
            subprocess.run([*command,"-f","-"], check=True, input=rules, text=True)
            yield {"inside": inside, "port": tproxy_port, "nft": command}
        finally:
            stop(process)


def yaml_write(path, document):
    yaml_lines = []
    for name, entries in document.items():
        if isinstance(entries, dict):
            yaml_lines.append(f"{name}: " + json.dumps(entries, ensure_ascii=False))
            continue
        yaml_lines.append(f"{name}:")
        for entry in entries:
            yaml_lines.append("  - " + json.dumps(entry, ensure_ascii=False))
    path.write_text("\n".join(yaml_lines) + "\n")


@contextmanager
def launch(binary, directory, config, control, stage):
    log_path = directory / f"{stage}.log"
    with log_path.open("wb") as log:
        core = subprocess.Popen([binary, config], stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 6
            while core.poll() is None and not control.exists() and time.monotonic() < deadline:
                time.sleep(0.03)

            def control_command(*args):
                data = subprocess.check_output([binary, "ctl", control, *args], timeout=5)
                return json.loads(data)

            control_command("status")
            yield control_command
        except BaseException:
            print(log_path.read_text(), file=sys.stderr)
            raise
        finally:
            if core.poll() is None:
                core.terminate()
                core.wait(timeout=5)
            control.unlink(missing_ok=True)


def listening_port(server):
    return server.server_address[1]


def exercise(binary, directory, origins, front, landing, dot, alternate_match, legacy_behavior, transparent):
    directory.mkdir(mode=0o700)
    profile, boot, control = (directory / name for name in ("profile.yaml", "boot.json", "world.sock"))
    rules = [
        f"IP-CIDR,{ORIGINS['domestic-a']}/32,DIRECT,no-resolve",
        f"IP-CIDR,{ORIGINS['domestic-b']}/32,DIRECT,no-resolve",
    ]
    expected_unmatched = FRONT_PEER
    if alternate_match:
        rules.extend((f"IP-CIDR,{ORIGINS['international']}/32,{ROUTE_GROUP},no-resolve", "MATCH,DIRECT"))
        expected_unmatched = DIRECT_PEER
    else:
        rules.append(f"MATCH,{ROUTE_GROUP}")
    yaml_write(profile, {
        "proxies": [
            {"name": FRONT_NAME, "type": "trojan", "server": FRONT, "port": listening_port(front),
             "password": PASSWORD, "sni": "fixture.test", "skip-cert-verify": True},
            {"name": LANDING_NAME, "type": "socks5", "server": LANDING, "port": listening_port(landing),
             "dialer-proxy": ROUTE_GROUP},
        ],
        "proxy-groups": [
            {"name": ROUTE_GROUP, "type": "select", "proxies": [FRONT_NAME]},
            {"name": LANDING_GROUP, "type": "select", "proxies": [LANDING_NAME, FRONT_NAME]},
            {"name": ALL, "type": "select", "proxies": [LANDING_GROUP, ROUTE_GROUP]},
            {"name": "GLOBAL", "type": "select", "proxies": ["DIRECT", "REJECT", FRONT_NAME, LANDING_NAME,
                                                             ROUTE_GROUP, LANDING_GROUP, ALL]},
        ],
        "rules": rules,
        "dns": {
            "enable": True, "use-system-hosts": False,
            "nameserver": ["udp://127.0.0.1:9"],
            "fallback": [f"tls://{DOT_ORIGIN}:{listening_port(dot)}"],
            "fallback-through-proxy": True,
            "fallback-filter": {"domain": ["dns-fixture.example"]},
            "fake-ip-filter":["dns-fixture.example"],
        },
    })
    with socket.socket() as listener:
        listener.bind((LOOPBACK, 0))
        port = listener.getsockname()[1]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
        listener.bind((LOOPBACK, 0))
        dns_port = listener.getsockname()[1]
    state = directory / "policy.json"
    settings = {
        "listen": f"{LOOPBACK}:{port}", "dns_listen": [f"{LOOPBACK}:{dns_port}"],
        "control_socket": str(control), "policy_state_file": str(state),
        "connect_timeout_ms": 2500, "profiles": {"fixture": str(profile)}, "active": "fixture",
        "initial_mode": "rule", "global_policy": "GLOBAL", "initial_selections": {
            "GLOBAL": "DIRECT", ALL: ROUTE_GROUP, LANDING_GROUP: FRONT_NAME, ROUTE_GROUP: FRONT_NAME,
        },
    }
    if transparent is not None:
        transparent_port = transparent["port"]
        settings["transparent_listen"] = [f"127.0.0.1:{transparent_port}", f"[::1]:{transparent_port}"]
    boot.write_text(json.dumps(settings))
    responses, dns_responses = [], []
    variant = "match-direct" if alternate_match else "match-rule-path"

    def probe(ctl, case, key, policy, chain, peer):
        mode = ctl("status")["mode"]
        origin = origins[key]
        label = f"{variant}/{case}/{key}"
        front_start, landing_start = len(front.events), len(landing.events)
        with open_probe(transparent, port, origin.server_address, label) as (result, client):
            address, source_port = client
            row, = [item for item in ctl("connections")["connections"]
                    if item["source"] == f"{address}:{source_port}"]
            assert result == origin.events[-1], (label, result)
            assert result["origin"] == ORIGINS[key] and result["label"] == label, result
            assert result["peer"] == peer, (label, f"expected {peer}", result, row)
            assert (row["policy"], row["chain"]) == (policy, chain), (label, row)
            front_delta = front.events[front_start:]
            landing_delta = landing.events[landing_start:]
            if peer == LANDING_PEER:
                assert [event["target"] for event in front_delta] == [landing.server_address], front_delta
                assert landing_delta == [{"target": origin.server_address, "peer": FRONT_PEER}], landing_delta
            elif peer == FRONT_PEER:
                assert [event["target"] for event in front_delta] == [origin.server_address], front_delta
                assert not landing_delta, landing_delta
            else:
                assert not front_delta and not landing_delta, (front_delta, landing_delta)
            responses.append({"case": case, "target": key, "mode": mode, "origin": ORIGINS[key],
                              "originPeer": result["peer"], "policy": policy, "chain": chain,
                              "frontTargets": [event["target"][0] for event in front_delta],
                              "landingPeers": [event["peer"] for event in landing_delta]})

    def check_rules(ctl, case):
        probe(ctl, case, "domestic-a", "DIRECT", ["DIRECT"], DIRECT_PEER)
        probe(ctl, case, "domestic-b", "DIRECT", ["DIRECT"], DIRECT_PEER)
        probe(ctl, case, "international", ROUTE_GROUP, [ROUTE_GROUP, FRONT_NAME], FRONT_PEER)
        policy = "DIRECT" if alternate_match else ROUTE_GROUP
        chain = ["DIRECT"] if alternate_match else [ROUTE_GROUP, FRONT_NAME]
        probe(ctl, case, "unmatched", policy, chain, expected_unmatched)

    def check_dns(ctl, case, peer):
        start = len(dot.events)
        rc = dns_transport(dns_port)
        assert rc == 2 and dot.events[start:] == [{"peer": peer}], (case, rc, dot.events[start:])
        dns_responses.append({"case": case, "mode": ctl("status")["mode"], "originPeer": peer,
                              "tlsClientHello": True, "response": "SERVFAIL fixture closed before TLS completed"})

    landing_chain = [ALL, LANDING_GROUP, LANDING_NAME, ROUTE_GROUP, FRONT_NAME]
    front_chain = [ALL, LANDING_GROUP, FRONT_NAME]

    def check_global(ctl, case, chain, peer):
        policy = ALL
        if legacy_behavior:
            policy, chain, peer = "GLOBAL", ["GLOBAL", "DIRECT"], DIRECT_PEER
        for key in origins:
            probe(ctl, case, key, policy, chain, peer)
    with launch(binary, directory, boot, control, "original") as ctl:
        assert ctl("status")["mode"] == "rule"
        check_rules(ctl, "rule")
        check_dns(ctl, "rule", DIRECT_PEER)
        for group, member in ((ALL, LANDING_GROUP), (LANDING_GROUP, LANDING_NAME)):
            assert ctl("select", group, member)["changed"]
        assert ctl("mode", "global")["changed"]
        check_global(ctl, "global-two-hop", landing_chain, LANDING_PEER)
        check_dns(ctl, "global-two-hop", DIRECT_PEER if legacy_behavior else LANDING_PEER)
        assert ctl("select", LANDING_GROUP, FRONT_NAME)["changed"]
        check_global(ctl, "global-front-only", front_chain, FRONT_PEER)
        check_dns(ctl, "global-front-only", DIRECT_PEER)
        assert ctl("select", LANDING_GROUP, LANDING_NAME)["changed"]
    with launch(binary, directory, boot, control, "restart") as ctl:
        status = ctl("status")
        assert status["mode"] == "global", status
        assert all(status["selections"][group] == member for group, member in
                   (("GLOBAL", "DIRECT"), (ALL, LANDING_GROUP), (LANDING_GROUP, LANDING_NAME))), status
        check_global(ctl, "global-after-restart", landing_chain, LANDING_PEER)
        check_dns(ctl, "global-after-restart", DIRECT_PEER if legacy_behavior else LANDING_PEER)
        assert ctl("mode", "direct")["changed"]
        for key in origins:
            probe(ctl, "direct", key, "DIRECT", ["DIRECT"], DIRECT_PEER)
        check_dns(ctl, "direct", DIRECT_PEER)
        assert ctl("mode", "rule")["changed"]
        check_rules(ctl, "rule-restored")
    return {"variant": variant, "rules": rules, "cases": responses, "dnsCases": dns_responses}



def exercise_ambiguous_global(binary, directory, origins, front, landing, transparent):
    directory.mkdir(mode=0o700)
    profile, boot, control, state = (
        directory / name for name in ("profile.yaml", "boot.json", "world.sock", "policy.json")
    )
    yaml_write(profile, {
        "proxies": [
            {"name": FRONT_NAME, "type": "trojan", "server": FRONT, "port": listening_port(front),
             "password": PASSWORD, "sni": "fixture.test", "skip-cert-verify": True},
            {"name": "落地 A", "type": "socks5", "server": LANDING,
             "port": listening_port(landing), "dialer-proxy": ROUTE_GROUP},
            {"name": "落地 B", "type": "socks5", "server": "203.0.113.24",
             "port": listening_port(landing), "dialer-proxy": ROUTE_GROUP},
        ],
        "proxy-groups": [
            {"name": ROUTE_GROUP, "type": "select", "proxies": [FRONT_NAME]},
            {"name": "一条出口", "type": "select", "proxies": ["落地 A"]},
            {"name": "另一条出口", "type": "select", "proxies": ["落地 B"]},
            {"name": "GLOBAL", "type": "select", "proxies": ["DIRECT"]},
        ],
        "rules": [f"MATCH,{ROUTE_GROUP}"],
    })
    with socket.socket() as reserve:
        reserve.bind((LOOPBACK, 0))
        port = reserve.getsockname()[1]
    settings = {
        "listen": f"{LOOPBACK}:{port}", "control_socket": str(control), "policy_state_file": str(state),
        "profiles": {"fixture": str(profile)}, "active": "fixture", "global_policy": "GLOBAL",
        "initial_mode": "rule", "connect_timeout_ms": 2500,
    }
    if transparent is not None:
        transparent_port = transparent["port"]
        settings["transparent_listen"] = [f"{LOOPBACK}:{transparent_port}", f"[::1]:{transparent_port}"]
    boot.write_text(json.dumps(settings))
    code = "world_global_outbound_ambiguous"
    cases = []
    origin = origins["international"]

    def probe_retained(mode, expected_peer, reason):
        with open_probe(transparent, port, origin.server_address, f"ambiguous/{mode}/{reason}") as (row, _):
            assert row["peer"] == expected_peer, row
        cases.append({"mode": mode, "originPeer": row["peer"], "error": reason})

    with launch(binary, directory, boot, control, "ambiguous") as ctl:
        for mode, peer in [("rule", FRONT_PEER), ("direct", DIRECT_PEER)]:
            ctl("mode", mode)
            before = ctl("status")
            stored = state.read_bytes()
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(5)
                client.connect(str(control))
                client.sendall(b'{"op":"mode","mode":"global"}\n')
                with client.makefile("rb") as reply:
                    refusal = json.loads(reply.readline())
            assert refusal == {"error": code}, refusal
            after = ctl("status")
            assert (after["mode"], after["generation"]) == (mode, before["generation"]), after
            assert state.read_bytes() == stored
            probe_retained(mode, peer, code)

    # Recreate the mode saved by the r1262 core when it accepted GLOBAL -> DIRECT.
    old = json.loads(state.read_bytes())
    old["mode"] = "global"
    state.write_text(json.dumps(old))
    subprocess.run([binary, "check", boot], check=True, capture_output=True)
    with launch(binary, directory, boot, control, "legacy-global-boot") as ctl:
        status = ctl("status")
        assert status["mode"] == "rule" and status["globalModeIssue"] == code, status
        assert json.loads(state.read_bytes())["mode"] == "rule"
        probe_retained("rule", FRONT_PEER, "legacy-global-recovery")
    return cases


def isolated(binary, parent_namespace, legacy_behavior, ingress, nft, loader, check_global_guard):
    assert str(Path("/proc/self/ns/net").readlink()) != parent_namespace
    assert {name for _, name in socket.if_nameindex()} == {"lo"}
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    for address in [*ORIGINS.values(), FRONT, LANDING, DOT_ORIGIN]:
        subprocess.run(["ip", "route", "add", "local", f"{address}/32", "dev", "lo",
                        "src", LOOPBACK], check=True)

    with TemporaryDirectory(prefix="world-global-real-") as temp, ExitStack() as fixtures:
        directory = Path(temp)
        cert, key = directory / "certificate.pem", directory / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=fixture.test"],
                       check=True, capture_output=True)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        origins = {name: fixtures.enter_context(serve(address, Origin)) for name, address in ORIGINS.items()}
        front = fixtures.enter_context(serve(FRONT, Trojan))
        landing = fixtures.enter_context(serve(LANDING, SocksLanding))
        dot = fixtures.enter_context(serve(DOT_ORIGIN, DoTObserver))
        origin_targets = {server.server_address for server in origins.values()} | {dot.server_address}
        front.tls = tls
        front.allowed = origin_targets | {landing.server_address}
        landing.allowed = origin_targets
        transparent = fixtures.enter_context(transparent_ingress(origins, nft, loader)) if ingress == "transparent" else None
        results = [exercise(binary, directory / str(i), origins, front, landing, dot, alternate, legacy_behavior, transparent)
                   for i, alternate in enumerate((False, True))]
        denials = exercise_ambiguous_global(
            binary, directory / "ambiguous", origins, front, landing, transparent,
        ) if check_global_guard else []
        interceptions = None
        if transparent is not None:
            counters = subprocess.check_output([*transparent["nft"], "-j", "list", "chain",
                                                "ip", "world_fixture", "capture"], text=True)
            interceptions, = [action["counter"]["packets"] for entry in json.loads(counters)["nftables"]
                              for action in entry.get("rule", {}).get("expr", []) if "counter" in action]
            assert interceptions >= sum(len(result["cases"]) for result in results), counters
    with binary.open("rb") as executable:
        digest = hashlib.file_digest(executable, "sha256").hexdigest()
    print(json.dumps({"binarySha256": digest, "isolatedNetwork": True, "legacyBehavior": legacy_behavior,
                      "ingress": ingress, "nftInterceptedPackets": interceptions,
                      "routing": results, "globalGuard": denials}, ensure_ascii=False))


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "--transparent-client":
        transparent_client(sys.argv[2], int(sys.argv[3]), sys.argv[4])
        sys.exit(0)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("core", type=Path)
    parser.add_argument("--netns-parent", help=argparse.SUPPRESS)
    parser.add_argument("--legacy-behavior", action="store_true",
                        help="expect the r1260 behavior on unmodified r1260")
    parser.add_argument("--ingress", choices=("socks", "transparent"), default="socks")
    parser.add_argument("--check-global-guard", action="store_true", help="exercise strict global mode and legacy state recovery")
    parser.add_argument("--nft", default="nft")
    parser.add_argument("--nft-loader", help="musl loader for an existing OpenWrt nft build")
    args = parser.parse_args()
    core = args.core.resolve(strict=True)
    if args.netns_parent:
        isolated(core, args.netns_parent, args.legacy_behavior, args.ingress,
                 args.nft, args.nft_loader, args.check_global_guard)
    else:
        options = ["--ingress", args.ingress, "--nft", args.nft]
        if args.legacy_behavior:
            options.append("--legacy-behavior")
        if args.check_global_guard:
            options.append("--check-global-guard")
        if args.nft_loader:
            options.extend(["--nft-loader", args.nft_loader])
        sys.exit(subprocess.call(["unshare", "--net", "--", sys.executable, str(Path(__file__).resolve()),
                                  str(core), "--netns-parent", str(Path("/proc/self/ns/net").readlink()), *options]))
