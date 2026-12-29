#!/usr/bin/env python3
"""Check World domain recovery with real TCP TPROXY, DNS and TLS in two private netns.

Run as root on Linux with Python 3.12+, iproute2, util-linux, OpenSSL, nftables and
kernel TPROXY support. No router, external network or production secrets are used.

    python3 tests/world_domain_recovery_fixture.py /path/to/world-core
    python3 tests/world_domain_recovery_fixture.py /path/to/old-world-core --baseline
    python3 tests/world_domain_recovery_fixture.py /path/to/world-core --nft-dir DIR

The default uses the system nft. For a bundled nft use --nft PATH and optionally
--loader PATH, or --nft-dir DIR for the x86-64 musl bundle.
"""

import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import ipaddress
import json
import os
import select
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

SCRIPT = Path(__file__).resolve()
NAMESPACE = Path("/proc/self/ns/net")
GATE = ("10.77.93.1", "fd93:77::1")
CLIENT = ("10.77.93.2", "fd93:77::2")
FRONT = "203.0.113.10"
# Public-form destinations are local routes inside the isolated gateway only.
ORIGIN = ("93.184.216.34", "2606:4700:abcd::81")
WRONG = ("93.184.216.35", "2606:4700:abcd::82")
FAKE_POOLS = ("198.18.0.0/15", "fdfe:dcba:9876::/96")
UNISSUED = ("198.19.250.42", "fdfe:dcba:9876::1:fa2a")
RESERVED = ("198.18.0.1", "fdfe:dcba:9876::1")
DIRECT, PROXY, BLOCK = "direct.fixture.test", "proxy.fixture.test", "deny.fixture.test"
SERVICES = (DIRECT, PROXY, BLOCK)
BOUND, SHARED = "bound.fixture.test", "shared.fixture.test"
PASSWORD = "isolated-peer"


def ip(*args, prefix=()):
    subprocess.run([*prefix, "ip", *args], check=True)


@contextmanager
def isolated_client(nft):
    """Create the gateway first. Never configure addresses or rules in the caller's netns."""
    parent = NAMESPACE.readlink()
    os.unshare(os.CLONE_NEWNET)
    gateway = NAMESPACE.readlink()
    if gateway == parent or {n for _, n in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("expected a fresh gateway network namespace")

    ip("link", "set", "lo", "up")
    for addr in (FRONT, *ORIGIN, *WRONG):
        # An address assigned to an interface would trigger the core's local-address guard.
        source = "::1" if ":" in addr else "127.0.0.1"
        ip("route", "add", "local", addr, "dev", "lo", "src", source)

    with subprocess.Popen(["unshare", "--net", "--", "sleep", "150"]) as proc:
        try:
            client_ns = Path(f"/proc/{proc.pid}/ns/net")
            deadline = time.monotonic() + 3
            while client_ns.readlink() == gateway:
                if time.monotonic() >= deadline or proc.poll() is not None:
                    raise RuntimeError("client network namespace did not start")
                time.sleep(0.01)
            inner = ["nsenter", "--target", str(proc.pid), "--net", "--no-fork", "--"]
            links = json.loads(subprocess.check_output([*inner, "ip", "-j", "link"]))
            if client_ns.readlink() == parent or [link["ifname"] for link in links] != ["lo"]:
                raise RuntimeError("expected a fresh client network namespace")

            ip("link", "add", "fixture-lan", "type", "veth", "peer", "name", "client0")
            ip("link", "set", "client0", "netns", str(proc.pid))
            ip("link", "set", "lo", "up", prefix=inner)
            for dev, ips, prefix in [("fixture-lan", GATE, ()), ("client0", CLIENT, inner)]:
                ip("address", "add", ips[0] + "/24", "dev", dev, prefix=prefix)
                ip("-6", "address", "add", ips[1] + "/64", "dev", dev, "nodad", prefix=prefix)
                ip("link", "set", dev, "up", prefix=prefix)

            for f, (af, route) in enumerate((("-4", "0.0.0.0/0"), ("-6", "::/0"))):
                ip(af, "rule", "add", "iif", "fixture-lan", "fwmark", "0x1", "lookup", "120")
                ip(af, "route", "add", "local", route, "dev", "lo", "table", "120")
                for net in (FAKE_POOLS[f], ORIGIN[f], WRONG[f]):
                    ip(af, "route", "add", net, "via", GATE[f], prefix=inner)
                family, loop = (("ip", "127.0.0.1"), ("ip6", "[::1]"))[f]
                rule = f"""table {family} capture {{
 chain ingress {{
  type filter hook prerouting priority mangle; policy accept;
  iifname "fixture-lan" {family} saddr {CLIENT[f]} tcp dport 443 meta mark set 0x1 tproxy to {loop}:18443 counter accept;
 }}
}}
"""
                subprocess.run([*nft, "-f", "-"], input=rule, text=True, check=True)
            yield [*inner, sys.executable, str(SCRIPT), "--client", str(gateway)]
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=4)


def exact(sock, length):
    data = bytearray()
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise EOFError
        data.extend(chunk)
    return bytes(data)


class MockDNS(socketserver.BaseRequestHandler):
    def handle(self):
        packet, sock = self.request
        offset = 12
        labels = []
        while packet[offset]:
            size = packet[offset]
            labels.append(packet[offset + 1:offset + 1 + size].decode("ascii").lower())
            offset += size + 1
        qtype, qclass = struct.unpack("!HH", packet[offset + 1:offset + 5])
        name = ".".join(labels)
        self.server.events.append((name, qtype))
        assert name in SERVICES and qclass == 1 and qtype in (1, 28), (name, qtype, qclass)
        # Change the generation while this DNS answer is still in flight.
        if self.server.before_answer:
            callback, self.server.before_answer = self.server.before_answer, None
            callback()
        addr = ipaddress.ip_address(ORIGIN[int(qtype == 28)]).packed
        response = packet[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + packet[12:offset + 5]
        response += struct.pack("!HHHIH", 0xc00c, qtype, 1, 120, len(addr)) + addr
        sock.sendto(response, self.client_address)


class Endpoint(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        self.server.events.append(self.client_address[0])
        with self.server.tls.wrap_socket(self.request, server_side=True) as tls:
            tls.sendall(b"ok:" + exact(tls, 16))
            # Wait until the parent has correlated the client port with the policy.
            try:
                tls.recv(1)
            except OSError:
                pass


def relay(tls, origin):
    # A single owner must drive both directions of the same OpenSSL object.
    # Concurrent recv/sendall can report an empty TLS read during ticket
    # writes even while both TCP peers are still established.
    while True:
        ready = [tls] if tls.pending() else select.select([tls, origin], [], [], 5)[0]
        if not ready:
            raise TimeoutError("idle fixture relay")
        for reader in ready:
            chunk = reader.recv(65536)
            if not chunk:
                return
            (origin if reader is tls else tls).sendall(chunk)


class Front(socketserver.BaseRequestHandler):
    """Decode the mock Trojan target before relaying to the isolated TLS endpoint."""

    def handle(self):
        self.request.settimeout(5)
        with self.server.tls.wrap_socket(self.request, server_side=True) as tls:
            assert exact(tls, 59) == hashlib.sha224(PASSWORD.encode()).hexdigest().encode() + b"\r\n\x01"
            kind = exact(tls, 1)[0]
            if kind == 3:
                dest = exact(tls, exact(tls, 1)[0]).decode()
            else:
                dest = str(ipaddress.ip_address(exact(tls, {1: 4, 4: 16}[kind])))
            assert exact(tls, 4) == struct.pack("!H", 443) + b"\r\n"
            self.server.events.append(dest)
            assert dest in (PROXY, *ORIGIN), dest
            # A distinct loopback source proves that the endpoint was reached via the proxy.
            with socket.create_connection((ORIGIN[0], 443), timeout=5,
                                          source_address=("127.0.0.2", 0)) as upstream:
                relay(tls, upstream)


@contextmanager
def serve(base, address, handler, ctx):
    class FixtureServer(base):
        address_family = socket.AF_INET6 if ":" in address[0] else socket.AF_INET
        daemon_threads = True
        allow_reuse_address = True

        def server_bind(self):
            if self.address_family == socket.AF_INET6:
                self.socket.setsockopt(socket.IPPROTO_IPV6, 78, 1)  # IPV6_FREEBIND
            super().server_bind()

        def handle_error(self, request, client_address):
            self.errors.append(repr(sys.exc_info()[1]))
            super().handle_error(request, client_address)

    with FixtureServer(address, handler) as srv:
        srv.tls, srv.events, srv.errors = ctx, [], []
        Thread(target=srv.serve_forever, args=(0.05,), daemon=True).start()
        try:
            yield srv
        finally:
            srv.shutdown()
            if srv.errors:
                raise AssertionError((address, srv.errors))


def dns_from_client(names=SERVICES):
    answers = {}
    for name in names:
        ips = []
        for f, qtype in enumerate((1, 28)):
            packet = struct.pack("!6H", 0x4a05, 256, 1, 0, 0, 0)
            packet += b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
            packet += b"\0" + struct.pack("!HH", qtype, 1)
            with socket.socket((socket.AF_INET, socket.AF_INET6)[f], socket.SOCK_DGRAM) as client:
                client.settimeout(4)
                client.connect((GATE[f], 18553))
                client.send(packet)
                reply = client.recv(4096)
            assert reply[:2] == packet[:2] and reply[3] & 15 == 0 and reply[6:8] == b"\0\x01", reply.hex()
            addr = ipaddress.ip_address(reply[-(4 if f == 0 else 16):])
            if name in SERVICES:
                assert addr in ipaddress.ip_network(FAKE_POOLS[f])
            else:
                assert str(addr) == ORIGIN[f]
            ips.append(str(addr))
        answers[name] = ips
    print(json.dumps(answers))


def tls_from_client(addr, name, expect, cert, fragment):
    """Send a real ClientHello split across writes, then verify TLS and an opaque payload."""
    context = ssl.create_default_context(cafile=cert)
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    # A literal IP suppresses SNI while keeping certificate verification enabled.
    tls = context.wrap_bio(incoming, outgoing, server_hostname=addr if name == "none" else name)

    def flush(sock):
        nonlocal fragment
        block = outgoing.read()
        if fragment:
            for size in (1, 3, 24):
                sock.sendall(block[:size])
                block = block[size:]
                time.sleep(0.012)
            fragment = False
        if block:
            sock.sendall(block)

    def exchange(sock, fn):
        while True:
            try:
                result = fn()
                flush(sock)
                return result
            except ssl.SSLWantReadError:
                flush(sock)
                chunk = sock.recv(65536)
                if not chunk:
                    raise EOFError
                incoming.write(chunk)

    with socket.create_connection((addr, 443), timeout=5) as sock:
        try:
            exchange(sock, tls.do_handshake)
        except (ConnectionResetError, BrokenPipeError, EOFError):
            assert expect == "deny", (addr, name, expect)
            print(json.dumps({"refused": True}))
            return
        assert expect != "deny"
        payload = os.urandom(16)
        exchange(sock, lambda: tls.write(payload))
        assert exchange(sock, lambda: tls.read(1024)) == b"ok:" + payload
        print(json.dumps({"tls": tls.version(), "sourcePort": sock.getsockname()[1]}), flush=True)
        sys.stdin.read(1)


@contextmanager
def launch(binary, root):
    control = root / "control"

    def ctl(*args):
        return json.loads(subprocess.check_output([binary, "ctl", control, *args], timeout=3))

    with subprocess.Popen([binary, root / "boot.json"], stdout=subprocess.DEVNULL,
                          env=dict(os.environ, ELYSIUM_WORLD_LOCAL_DNS_ZONES="/internal.test/"),
                          stderr=subprocess.PIPE) as core:
        try:
            deadline = time.monotonic() + 6
            while not control.exists():
                if core.poll() is not None:
                    raise RuntimeError(core.stderr.read().decode())
                if time.monotonic() >= deadline:
                    raise TimeoutError("control socket timeout")
                time.sleep(0.01)
            assert ctl("status")["mode"] == "rule"
            yield ctl
        finally:
            if core.poll() is None:
                core.terminate()
            core.wait(timeout=4)
            control.unlink(missing_ok=True)


def setup(root):
    cert, key = root / "cert.pem", root / "key.pem"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert,
        "-days", "1", "-subj", "/CN=fixture.test", "-addext",
        "subjectAltName=" + ",".join("DNS:" + host for host in SERVICES),
    ], capture_output=True, check=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    profile = {
        "ipv6": True,
        "hosts": {"alias.fixture.test": "host.internal.test", BOUND: ORIGIN, SHARED: ORIGIN},
        "dns": {"enable": True, "ipv6": True, "enhanced-mode": "fake-ip", "use-hosts": True,
                "use-system-hosts": False, "nameserver": ["udp://127.0.0.1:18554"]},
        "proxies": [{"name": "front", "type": "trojan", "server": FRONT, "port": 19443,
                     "password": PASSWORD, "sni": "fixture.test", "skip-cert-verify": True}],
        "proxy-groups": [{"name": "Route", "type": "select", "proxies": ["front"]}],
        "rules": [f"DOMAIN,{BOUND},REJECT", f"DOMAIN,{SHARED},DIRECT",
                  f"DOMAIN,{DIRECT},DIRECT", f"DOMAIN,{BLOCK},REJECT",
                  f"DOMAIN,{PROXY},Route", "MATCH,Route"],
    }
    (root / "profile.yaml").write_text(json.dumps(profile))
    boot = dict(
        listen="127.0.0.1:18444", transparent_listen=["127.0.0.1:18443", "[::1]:18443"],
        control_socket=str(root / "control"), connect_timeout_ms=2500, active="fixture",
        profiles={"fixture": str(root / "profile.yaml")}, initial_mode="rule",
        fake_ip_state=str(root / "slots"), reserve_r1224_fakeip_range=True,
        dns_listen=[f"{GATE[0]}:18553", f"[{GATE[1]}]:18553"],
    )
    (root / "boot.json").write_text(json.dumps(boot))
    return cert, ctx


def exercise(binary, nft, baseline, repeat_proxy=1):
    with TemporaryDirectory(prefix="world-domain-") as directory, ExitStack() as stack:
        root = Path(directory)
        client = stack.enter_context(isolated_client(nft))
        cert, ctx = setup(root)

        def start(base, host, port, handler):
            return stack.enter_context(serve(base, (host, port), handler, ctx))

        origins = [start(socketserver.ThreadingTCPServer, host, 443, Endpoint)
                   for host in (*ORIGIN, *WRONG)]
        front = start(socketserver.ThreadingTCPServer, FRONT, 19443, Front)
        dns = start(socketserver.UDPServer, "127.0.0.1", 18554, MockDNS)
        dns.before_answer = None
        report = []
        observations = {}

        def check_counts(ctl, phase, **expected):
            if baseline:
                return
            actual = ctl("status")["diagnostics"]["domainRecovery"]
            assert {k: v for k, v in actual.items() if v} == expected, (phase, actual, expected)
            observations[phase] = actual

        def query(*names):
            return json.loads(subprocess.check_output([*client, "dns", *names], timeout=12))

        def ledger():
            return [hashlib.sha256((root / item).read_bytes()).hexdigest()
                    for item in ("slots", "slots.namespace")]

        def probe(ctl, label, addr, name, expect, fragment=True):
            before = len(front.events)
            old = [len(s.events) for s in origins]
            family = int(":" in addr)
            case = dict(case=label, family=6 if family else 4, sni=name, expected=expect)
            command = [*client, "tls", addr, name, expect, str(cert), "yes" if fragment else "no"]
            with subprocess.Popen(command, stdout=subprocess.PIPE, stdin=subprocess.PIPE,
                                  text=True) as flow:
                try:
                    line = flow.stdout.readline()
                    assert line, case
                    result = json.loads(line)
                    if expect == "deny":
                        assert result == {"refused": True}
                    else:
                        port = result["sourcePort"]
                        source = f"[{CLIENT[1]}]:{port}" if family else f"{CLIENT[0]}:{port}"
                        rows = ctl("connections")["connections"]
                        matches = [r for r in rows if r["source"] == source]
                        assert len(matches) == 1, (case, source, rows)
                        row = matches[0]
                        assert row["policy"] == expect, (case, row)
                        case.update(policy=row["policy"], destination=row["destination"],
                                    tls=result["tls"])
                finally:
                    flow.stdin.close()
                    assert flow.wait(timeout=4) == 0, case

            touched = [src for srv, prev in zip(origins, old) for src in srv.events[prev:]]
            delta = front.events[before:]
            if expect == "deny":
                assert not touched and not delta, (case, touched, delta)
            elif expect == "Route":
                # A verified real address must remain the proxy's target, even with SNI.
                expected = addr if addr in ORIGIN else PROXY
                assert touched == ["127.0.0.2"] and delta == [expected], (case, touched, delta)
                case.update(proxyTarget=delta[0])
            else:
                assert len(touched) == 1 and touched[0] != "127.0.0.2" and not delta, (case, touched, delta)
                if addr in ORIGIN:
                    assert len(origins[family].events) == old[family] + 1, (case, touched, old)
                case.update(originSource=touched[0])
            report.append(case)
            print(json.dumps(case), file=sys.stderr, flush=True)

        with launch(binary, root) as ctl:
            fake = query()
            assert all(ipaddress.ip_address(ips[0]) in ipaddress.ip_network("198.19.0.0/16")
                       for ips in fake.values())
            for f in range(2):
                probe(ctl, "mapped-direct", fake[DIRECT][f], DIRECT, "DIRECT")
                for _ in range(repeat_proxy):
                    probe(ctl, "mapped-proxy", fake[PROXY][f], PROXY, "Route")
                probe(ctl, "mapped-reject", fake[BLOCK][f], BLOCK, "deny")
            check_counts(ctl, "mapped")
            known = ledger()

        direct = "deny" if baseline else "DIRECT"
        proxy = "deny" if baseline else "Route"
        for f in range(2):
            # A and AAAA share a slot. Restart independently to test both families cold.
            with launch(binary, root) as ctl:
                probe(ctl, "mismatched-existing-name", fake[DIRECT][f], PROXY, "deny")
                probe(ctl, "missing-name", fake[DIRECT][f], "none", "deny", False)
                probe(ctl, "unissued", UNISSUED[f], DIRECT, "deny")
                probe(ctl, "reserved", RESERVED[f], DIRECT, "deny")
                probe(ctl, "mapped-policy-deny", fake[BLOCK][f], BLOCK, "deny")
                probe(ctl, "recover-direct", fake[DIRECT][f], DIRECT, direct)
                probe(ctl, "recover-proxy", fake[PROXY][f], PROXY, proxy)
                assert known == ledger(), "handshakes must not allocate slots or persist names"
                assert query() == fake
                probe(ctl, "dns-relearned", fake[DIRECT][f], DIRECT, "DIRECT")
                check_counts(ctl, f"cold-{f}", fakeMismatch=1, unavailable=1, fakeRestored=3)
                assert known == ledger()

        with launch(binary, root) as ctl:
            for f in range(2):
                probe(ctl, "real-unmatched", WRONG[f], DIRECT, "deny")
                probe(ctl, "real-reject", ORIGIN[f], BLOCK, "deny")
                probe(ctl, "real-direct", ORIGIN[f], DIRECT, direct)
                probe(ctl, "real-proxy", ORIGIN[f], PROXY, proxy)
                probe(ctl, "real-no-name", ORIGIN[f], "none", "deny", False)
            check_counts(ctl, "real", realMismatch=2, unavailable=2, realVerified=6)
            sent = len(dns.events)
            probe(ctl, "local-zone", ORIGIN[0], "host.internal.test", "deny")
            probe(ctl, "local-alias", ORIGIN[1], "alias.fixture.test", "deny")
            assert len(dns.events) == sent
            assert known == ledger()

        with launch(binary, root) as ctl:
            # The same client gets a different, authoritative DNS binding
            # before verification finishes. Its REJECT must take precedence.
            if baseline:
                query(BOUND)
            else:
                dns.before_answer = lambda: query(BOUND)
            probe(ctl, "concurrent-attribution", ORIGIN[0], DIRECT, "deny")
            assert dns.before_answer is None
            probe(ctl, "known-reject", ORIGIN[1], DIRECT, "deny")
            query(SHARED)
            for addr in ORIGIN:
                probe(ctl, "shared-conflict", addr, DIRECT, "deny")
            check_counts(ctl, "concurrent", attributionChanged=1)
            assert known == ledger()

        with launch(binary, root) as ctl:
            dns.before_answer = lambda: ctl("mode", "direct")
            probe(ctl, "snapshot-changed", ORIGIN[0], PROXY, "deny")
            assert ctl("status")["mode"] == ("rule" if baseline else "direct")
            assert known == ledger()

        counters = {}
        for af in ("ip", "ip6"):
            cmd = [*nft, "-j", "list", "chain", af, "capture", "ingress"]
            data = json.loads(subprocess.check_output(cmd))
            packets, = [expr["counter"]["packets"] for row in data["nftables"]
                        for expr in row.get("rule", {}).get("expr", []) if "counter" in expr]
            assert packets >= len(report) // 2, (af, packets)
            counters[af] = packets
        with binary.open("rb") as f:
            sha = hashlib.file_digest(f, "sha256").hexdigest()
    print(json.dumps({"result": "PASS", "isolated": True, "baseline": baseline,
                      "binarySha256": sha, "ledgerIntact": True, "dnsQueries": dns.events,
                      "packets": counters, "count": len(report), "cases": report,
                      "domainRecovery": observations}, indent=2))


def main():
    if not __debug__:
        raise RuntimeError("assertions required, do not use -O or PYTHONOPTIMIZE")
    if sys.argv[1:2] == ["--client"]:
        parent_ns = Path(f"/proc/{os.getppid()}/ns/net").readlink()
        if (len(sys.argv) < 4 or str(parent_ns) != sys.argv[2] or NAMESPACE.readlink() == parent_ns
                or {n for _, n in socket.if_nameindex()} != {"lo", "client0"}):
            raise RuntimeError("expected isolated fixture client")
        if sys.argv[3:] == ["dns"]:
            dns_from_client()
        elif len(sys.argv) == 5 and sys.argv[3] == "dns" and sys.argv[4] in (BOUND, SHARED):
            dns_from_client([sys.argv[4]])
        elif len(sys.argv) == 9 and sys.argv[3] == "tls":
            tls_from_client(*sys.argv[4:8], sys.argv[8] == "yes")
        else:
            raise ValueError("invalid client operation")
        return

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--repeat-proxy", type=int, default=1)
    parser.add_argument("--baseline", action="store_true", help="expect both recovery paths to fail")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--nft-dir", type=Path, help="directory with nft and the musl loader")
    source.add_argument("--nft", type=Path, help="nft executable, defaults to nft on PATH")
    parser.add_argument("--loader", type=Path, help="dynamic loader for nft and its adjacent libraries")
    args = parser.parse_args()
    executable, loader = args.nft, args.loader
    if args.nft_dir:
        executable = args.nft_dir / "nft"
        loader = loader or args.nft_dir / "ld-musl-x86_64.so.1"
    if loader and not executable:
        parser.error("--loader requires --nft or --nft-dir")
    nft = [executable.resolve(strict=True)] if executable else ["nft"]
    if loader:
        nft = [loader.resolve(strict=True), "--library-path", nft[0].parent, *nft]
    assert args.repeat_proxy >= 1
    exercise(args.binary.resolve(strict=True), nft, args.baseline, args.repeat_proxy)


if __name__ == "__main__":
    main()
