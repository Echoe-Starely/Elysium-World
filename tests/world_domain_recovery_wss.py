"""Two synthetic peers, two simultaneous WSS channels in the existing isolated fixture."""
import argparse
import base64
import hashlib
import json
import os
import queue
import socket
import socketserver
import ssl
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory

sys.dont_write_bytecode = True
import world_domain_recovery_fixture as lab

if not __debug__:
    raise RuntimeError("assertions required")


def accept(key):
    return base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())


def headers(sock):
    buf = bytearray()
    while not buf.endswith(b"\r\n\r\n"):
        assert len(buf) < 4096
        buf += lab.exact(sock, 1)
    first, *fields = bytes(buf[:-4]).split(b"\r\n")
    fields = dict(line.split(b": ", 1) for line in fields)
    assert fields[b"Upgrade"] == b"websocket" and fields[b"Connection"] == b"Upgrade"
    return first, fields


def mask(payload, key):
    return bytes(b ^ key[i % 4] for i, b in enumerate(payload))


class Hub(socketserver.BaseRequestHandler):
    inbox = [queue.Queue(), queue.Queue()]

    def handle(self):
        self.request.settimeout(8)
        with self.server.tls.wrap_socket(self.request, server_side=True) as s:
            first, fields = headers(s)
            role = [b"GET /mock/0 HTTP/1.1", b"GET /mock/1 HTTP/1.1"].index(first)
            assert fields[b"Host"].decode() == lab.SERVICES[role]
            assert fields[b"Sec-WebSocket-Version"] == b"13"
            key = fields[b"Sec-WebSocket-Key"]
            assert len(base64.b64decode(key, validate=True)) == 16
            s.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                      b"Connection: Upgrade\r\nSec-WebSocket-Accept: " + accept(key) + b"\r\n\r\n")
            assert lab.exact(s, 2) == b"\x82\xa0"  # masked binary, 32 bytes
            masking_key = lab.exact(s, 4)
            payload = mask(lab.exact(s, 32), masking_key)
            self.server.events.append((role, self.client_address[0]))
            self.inbox[1 - role].put(payload)
            s.sendall(b"\x82\x20" + self.inbox[role].get(timeout=7))
            assert lab.exact(s, 2) == b"\x88\x82"
            masking_key = lab.exact(s, 4)
            assert mask(lab.exact(s, 2), masking_key) == b"\x03\xe8"
            s.sendall(b"\x88\x02\x03\xe8")


def peer(parent, cert, addr, ident):
    ns = Path(f"/proc/{os.getppid()}/ns/net").readlink()
    if str(ns) != parent or ns == lab.NAMESPACE.readlink() or {n for _, n in socket.if_nameindex()} != {"lo", "client0"}:
        raise RuntimeError("fixture client namespace required")
    role = int(ident)
    name = lab.SERVICES[role]
    context = ssl.create_default_context(cafile=cert)
    with socket.create_connection((addr, 443), timeout=8) as raw, context.wrap_socket(raw, server_hostname=name) as s:
        key = base64.b64encode(os.urandom(16))
        s.sendall(f"GET /mock/{role} HTTP/1.1\r\nHost: {name}\r\n".encode() +
                  b"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                  b"Sec-WebSocket-Key: " + key + b"\r\n\r\n")
        first, fields = headers(s)
        assert first == b"HTTP/1.1 101 Switching Protocols" and fields[b"Sec-WebSocket-Accept"] == accept(key)
        data, key = os.urandom(32), os.urandom(4)
        s.sendall(b"\x82\xa0" + key + mask(data, key))
        assert lab.exact(s, 2) == b"\x82\x20"
        remote = lab.exact(s, 32)
        print(json.dumps(dict(role=role, host=name, family=6 if ":" in addr else 4,
                              port=s.getsockname()[1], tls=s.version(), http=101,
                              sent=hashlib.sha256(data).hexdigest(), received=hashlib.sha256(remote).hexdigest())), flush=True)
        sys.stdin.read(1)
        key = os.urandom(4)
        s.sendall(b"\x88\x82" + key + mask(b"\x03\xe8", key))
        assert lab.exact(s, 4) == b"\x88\x02\x03\xe8"


def run(core, nft_dir):
    nft = ["nft"] if nft_dir is None else [
        nft_dir / "ld-musl-x86_64.so.1", "--library-path", nft_dir, nft_dir / "nft"
    ]
    reports = []
    with TemporaryDirectory(prefix="mock-wss-") as tmp, ExitStack() as stack:
        root = Path(tmp)
        client = stack.enter_context(lab.isolated_client(nft))
        cert, ctx = lab.setup(root)
        def serve(host, port, handler, base=socketserver.ThreadingTCPServer):
            return stack.enter_context(lab.serve(base, (host, port), handler, ctx))
        hubs = [serve(host, 443, Hub) for host in lab.ORIGIN]
        front = serve(lab.FRONT, 19443, lab.Front)
        dns = serve("127.0.0.1", 18554, lab.MockDNS, socketserver.UDPServer)
        dns.before_answer = None
        with lab.launch(core, root):
            fake = json.loads(subprocess.check_output([*client, "dns"], timeout=10))
        def ledger():
            return [(root / f).read_bytes() for f in ("slots", "slots.namespace")]
        known = ledger()
        for recovery in ("fakeRestored", "realVerified"):
            for swap in (0, 1):
                for srv in [front, *hubs]:
                    srv.events.clear()
                with lab.launch(core, root) as ctl, ExitStack() as flows:
                    peers = []
                    for role in (0, 1):
                        family = role ^ swap
                        addr = (fake[lab.SERVICES[role]] if recovery == "fakeRestored" else lab.ORIGIN)[family]
                        cmd = [*client[:-3], "-B", str(Path(__file__).resolve()), "--peer", client[-1], cert, addr, str(role)]
                        peers.append(flows.enter_context(subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)))
                    try:
                        pair = [json.loads(p.stdout.readline()) for p in peers]
                        rows = ctl("connections")["connections"]
                        for i, side in enumerate(pair):
                            assert side["tls"] == "TLSv1.3" and side["http"] == 101
                            assert side["sent"] == pair[1-i]["received"] != side["received"]
                            src = lab.CLIENT[0] if side["family"] == 4 else f"[{lab.CLIENT[1]}]"
                            row, = [r for r in rows if r["source"] == f"{src}:{side['port']}"]
                            assert row["policy"] == ("DIRECT", "Route")[i]
                            side.update(policy=row["policy"], destination=row["destination"])
                        assert front.events == [lab.PROXY if recovery == "fakeRestored" else lab.ORIGIN[1 ^ swap]]
                        sources = dict(event for h in hubs for event in h.events)
                        assert sources[1] == "127.0.0.2" and sources[0] != sources[1]
                        counts = ctl("status")["diagnostics"]["domainRecovery"]
                        assert counts[recovery] == 2, counts
                    finally:
                        for p in peers:
                            p.stdin.close()
                        assert [p.wait(timeout=9) for p in peers] == [0, 0]
                assert known == ledger()
                reports.append(dict(recovery=recovery, peers=pair, counters=counts,
                                    proxyTarget=front.events[0], maskedBothWays=True, closeCode=1000))
                print(recovery, swap, "two validated WSS upgrades and crossed binary payloads PASS", file=sys.stderr)
    print(json.dumps(dict(result="PASS", binarySha256=hashlib.sha256(core.read_bytes()).hexdigest(),
                          isolated=True, simulatedPeers="two processes in one isolated client namespace",
                          pairs=len(reports), connections=2*len(reports), ledgerIntact=True, cases=reports), indent=2))


if __name__ == "__main__":
    if len(sys.argv) == 6 and sys.argv[1] == "--peer":
        peer(*sys.argv[2:])
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("core", type=Path)
        parser.add_argument("--nft-dir", type=Path, help="directory containing nft and its musl loader")
        args = parser.parse_args()
        run(args.core.resolve(strict=True), args.nft_dir.resolve(strict=True) if args.nft_dir else None)
