"""Verify TCP policy DNS and numeric SOCKS destinations in two private Linux namespaces.

Run as root in a network namespace with only lo: python3 world_core_tcp_policy_dns.py --core ELF.
The GeoIP fixture assigns one documentation address to CN. No public routes or services are used.
Optionally set WORLD_DOMESTIC_BOOT to an offline release fixture with hosts mapped to
192.0.2.31 and pass --domestic-tests PATH to the world-core test executable.
"""
import argparse
import asyncio
from collections import Counter
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time

from world_core_hy2_smoke import address, certificates, child, copy_stream, request, unused_port
from world_core_udp_wire import endpoint

GEO, CIDR, FOREIGN = "192.0.2.31", "192.0.2.32", "198.51.100.19"
ROUTER, PEER = "10.73.2.1", "10.73.2.2"
ROUTER6, PEER6 = "2001:db8:2::1", "2001:db8:2::2"
NATIVE4, NATIVE6 = "203.0.113.22", "2001:db8:113::22"
UNMATCHED6 = "2001:db8:114::22"
ORIGIN_PORT, FRONT_PORT = 9454, 9455
EXPLICIT = "explicit.policy.test"
SERVERS = (GEO, CIDR, FOREIGN, NATIVE4, NATIVE6, UNMATCHED6)
ANSWERS = {"geo.policy.test": [GEO], "cidr.policy.test": [CIDR],
           "foreign.policy.test": [FOREIGN], "mixed.policy.test": [GEO, FOREIGN], "empty.policy.test": []}


def command(*args):
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL)


def wait(file):
    deadline = time.monotonic() + 5
    while not file.exists():
        if time.monotonic() >= deadline:
            raise TimeoutError(file.name)
        time.sleep(0.02)


def synthetic_geoip():
    # Protobuf GeoIPList.entry { country_code: CN, cidr: {ip: GEO, prefix: 32} }.
    def field(tag, body):
        return bytes((tag << 3 | 2, len(body))) + body
    cidr = field(1, socket.inet_aton(GEO)) + bytes((16, 32))
    return field(1, field(1, b"CN") + field(2, cidr))


async def serve_peer(directory):
    (directory / "namespace-ready").touch()
    await asyncio.to_thread(wait, directory / "link-moved")
    for name in ("lo", "wire-peer"):
        command("ip", "link", "set", name, "up")
    command("ip", "addr", "add", f"{PEER}/30", "dev", "wire-peer")
    command("ip", "-6", "addr", "add", f"{PEER6}/64", "dev", "wire-peer", "nodad")
    for ip in SERVERS:
        if ":" in ip:
            command("ip", "-6", "addr", "add", f"{ip}/128", "dev", "lo", "nodad")
        else:
            command("ip", "addr", "add", f"{ip}/32", "dev", "lo")

    def record(*fields):
        with (directory / "events").open("a") as log:
            print(json.dumps(fields), file=log)

    async def echo(reader, writer):
        try:
            record("origin", writer.get_extra_info("sockname")[0], writer.get_extra_info("peername")[0])
            writer.write(await reader.readexactly(4))
            await writer.drain()
        finally:
            writer.close()

    async def proxy(reader, writer):
        remote = None
        try:
            expected = hashlib.sha224(b"synthetic").hexdigest().encode() + b"\r\n\x01"
            assert await reader.readexactly(len(expected)) == expected
            host = await address(reader, (await reader.readexactly(1))[0])
            port = int.from_bytes(await reader.readexactly(2), "big")
            assert await reader.readexactly(2) == b"\r\n"
            record("front", host, port)
            assert host in (FOREIGN, EXPLICIT, NATIVE4, NATIVE6) and port == ORIGIN_PORT
            destination = CIDR if host == EXPLICIT else host
            upstream, remote = await asyncio.open_connection(
                destination, port, local_addr=(PEER6 if ":" in destination else PEER, 0)
            )
            await asyncio.gather(copy_stream(reader, remote), copy_stream(upstream, writer))
        finally:
            if remote:
                remote.close()
            writer.close()

    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(directory / "server.pem", directory / "server.key")
    servers = [await asyncio.start_server(echo, ip, ORIGIN_PORT) for ip in SERVERS]
    servers.append(await asyncio.start_server(proxy, PEER, FRONT_PORT, ssl=tls))
    try:
        (directory / "servers-ready").touch()
        await asyncio.Future()
    finally:
        for server in servers:
            server.close()


async def exercise(core, directory, domestic_tests=None):
    queries = Counter()

    def dns(transport, packet, client):
        index, labels = 12, []
        while packet[index]:
            end = index + packet[index] + 1
            labels.append(packet[index+1:end].decode("ascii"))
            index = end
        name = ".".join(labels)
        assert packet[index+1:index+5] == b"\x00\x01\x00\x01"
        queries[name] += 1
        ips = ANSWERS[name]
        records = b"".join(bytes.fromhex("c00c00010001000000000004") + socket.inet_aton(ip) for ip in ips)
        transport.sendto(packet[:2] + struct.pack("!5H", 0x8180, 1, len(ips), 0, 0)
                         + packet[12:index+5] + records, client)

    certificates(directory, "openssl")
    (directory / "GeoIP.dat").write_bytes(synthetic_geoip())
    (directory / "events").touch()
    async with endpoint("127.0.0.1", dns) as resolver:
        port = unused_port()
        profile = {"elysium-geoip-file": "GeoIP.dat", "dns": {"enable": True, "ipv6": False,
                    "use-system-hosts": False, "nameserver": [f"127.0.0.1:{resolver.port}"]},
                   "proxies": [{"name": "front", "type": "trojan", "server": PEER, "port": FRONT_PORT,
                                "sni": "localhost", "password": "synthetic", "ca-str": (directory / "ca.pem").read_text()}],
                   "proxy-groups": [{"name": "Final", "type": "select", "proxies": ["front"]}],
                   "rules": [
                       f"DOMAIN,{EXPLICIT},Final",
                       "DOMAIN,blocked.policy.test,REJECT",
                       "GEOIP,CN,DIRECT",
                       f"IP-CIDR,{CIDR}/32,DIRECT",
                       "IP-CIDR,203.0.113.20/30,Final,no-resolve",
                       "IP-CIDR6,2001:db8:113::/64,Final,no-resolve",
                       "MATCH,Final",
                   ]}
        (directory / "profile.json").write_text(json.dumps(profile))
        config = {"listen": f"127.0.0.1:{port}", "active": "test", "control_socket": str(directory / "sock"),
                  "profiles": {"test": "profile.json"}}
        boot = directory / "boot.json"
        boot.write_text(json.dumps(config))
        with ExitStack() as stack:
            peer = stack.enter_context(subprocess.Popen(["unshare", "--net", sys.executable, __file__, "--peer", directory]))
            stack.callback(peer.terminate)
            await asyncio.to_thread(wait, directory / "namespace-ready")
            command("ip", "link", "add", "wire-core", "type", "veth", "peer", "name", "wire-peer")
            try:
                command("ip", "link", "set", "wire-peer", "netns", str(peer.pid))
                command("ip", "addr", "add", f"{ROUTER}/30", "dev", "wire-core")
                command("ip", "link", "set", "wire-core", "up")
                command("ip", "-6", "addr", "add", f"{ROUTER6}/64", "dev", "wire-core", "nodad")
                for ip in SERVERS:
                    if ":" in ip:
                        command("ip", "-6", "route", "add", f"{ip}/128", "via", PEER6)
                    else:
                        command("ip", "route", "add", f"{ip}/32", "via", PEER)
                (directory / "link-moved").touch()
                await asyncio.to_thread(wait, directory / "servers-ready")
                async with child(core, [boot], directory, "world", port):
                    rejected = ("mixed.policy.test", "empty.policy.test", FOREIGN, UNMATCHED6)
                    for name in [*ANSWERS, EXPLICIT, NATIVE4, NATIVE6, FOREIGN, UNMATCHED6]:
                        status, reader, writer = await request(port, ORIGIN_PORT, name)
                        try:
                            if name in (FOREIGN, UNMATCHED6):
                                assert status == 2, (name, status)
                            elif name in rejected:
                                assert status != 0, name
                            else:
                                assert status == 0, (name, status)
                                writer.write(b"test")
                                await writer.drain()
                                assert await reader.readexactly(4) == b"test", name
                        finally:
                            writer.close()
                            await writer.wait_closed()
                if domestic_tests:
                    test = "profile::tests::domestic_site_uses_direct_while_overseas_destinations_keep_the_landing"
                    env = dict(os.environ, WORLD_DOMESTIC_ORIGIN=f"{GEO}:{ORIGIN_PORT}")
                    result = await asyncio.to_thread(
                        subprocess.run, [domestic_tests, "--ignored", "--exact", test],
                        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=45)
                    assert result.returncode == 0 and b"1 passed" in result.stdout, test
            finally:
                command("ip", "link", "del", "wire-core")
    assert queries == Counter({name: 1 for name in ANSWERS}), queries
    observed = [json.loads(line) for line in (directory / "events").read_text().splitlines()]
    if domestic_tests:
        assert observed[-9:] == [["origin", GEO, ROUTER]] * 9
        observed = observed[:-9]
    assert observed == [["origin", GEO, ROUTER], ["origin", CIDR, ROUTER],
                        ["front", FOREIGN, ORIGIN_PORT], ["origin", FOREIGN, PEER],
                        ["front", EXPLICIT, ORIGIN_PORT], ["origin", CIDR, PEER],
                        ["front", NATIVE4, ORIGIN_PORT], ["origin", NATIVE4, PEER],
                        ["front", NATIVE6, ORIGIN_PORT], ["origin", NATIVE6, PEER6]], observed
    return {"status": "PASS", "coreSha256": hashlib.sha256(core.read_bytes()).hexdigest(), "usesPhysicalDevices": False,
            "dnsQueries": dict(queries), "wireEvents": observed, "rejected": list(rejected),
            **({"domesticDirectEchoes": 9} if domestic_tests else {})}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--core", type=Path)
    mode.add_argument("--peer", type=Path)
    parser.add_argument("--domestic-tests", type=Path, help="Rust test executable for WORLD_DOMESTIC_BOOT")
    parser.add_argument("--output", type=Path, help="write the verified DNS and wire observations as JSON")
    args = parser.parse_args()
    if args.peer:
        asyncio.run(serve_peer(args.peer))
    else:
        assert socket.if_nameindex() == [(1, "lo")], "an empty private network namespace is required"
        command("ip", "link", "set", "lo", "up")
        with tempfile.TemporaryDirectory(prefix="tcp-policy-") as folder:
            result = asyncio.run(asyncio.wait_for(
                exercise(args.core.resolve(strict=True), Path(folder), args.domestic_tests),
                75 if args.domestic_tests else 24))
        print(json.dumps(result))
        if args.output:
            args.output.write_text(json.dumps(result, indent=2) + "\n")
