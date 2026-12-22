"""UDP protocol interop on isolated loopback. No public endpoints or system networking changes.

Build the Rust test executable with cargo test --no-run, then provide --rust-tests,
--hysteria (official v2), --sing-box and optionally --openssl.
"""
import argparse
import asyncio
from contextlib import asynccontextmanager
import json
import os
from pathlib import Path
import socket
import tempfile

from world_core_hy2_smoke import certificates, child, unused_port

FRONT_SOURCE = "127.0.0.2"
EXIT = "127.0.0.3"
RELAY = "127.0.0.4"
ORIGIN = "127.0.0.5"
DOMAIN = b"resolved.only.by.exit.invalid"


class DatagramPeer(asyncio.DatagramProtocol):
    def __init__(self, handler):
        self.handler = handler
        self.peers = []
        self.errors = []

    def connection_made(self, transport):
        self.transport = transport
        self.port = transport.get_extra_info("sockname")[1]

    def datagram_received(self, data, peer):
        self.peers.append(peer[0])
        try:
            self.handler(self.transport, data, peer)
        except Exception as error:
            self.errors.append(error)


@asynccontextmanager
async def endpoint(host, handler):
    transport, protocol = await asyncio.get_running_loop().create_datagram_endpoint(
        lambda: DatagramPeer(handler), local_addr=(host, 0))
    try:
        yield protocol
        assert not protocol.errors, protocol.errors
    finally:
        transport.close()


async def driver(args, directory, target, refusal=False):
    env = {**os.environ, "WORLD_FIXTURE_CONFIG": str(directory / "client.json"),
           "WORLD_FIXTURE_TARGET": target}
    if refusal:
        env["WORLD_FIXTURE_REFUSAL"] = "1"
    proc = await asyncio.create_subprocess_exec(
        args.rust_tests, "--exact", "udp_route::tests::interop_with_reference_fronts", "--ignored",
        "--nocapture", cwd=directory, env=env, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    output = (await asyncio.wait_for(proc.communicate(), 20))[0].decode(errors="replace")
    assert proc.returncode == 0 and "1 passed" in output, output


async def exercise(args, directory):
    certificates(directory, args.openssl)
    def echo(transport, data, src):
        transport.sendto(data, src)

    async with endpoint(ORIGIN, echo) as origin:
        loop = asyncio.get_running_loop()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as direct_probe:
            direct_probe.bind(("127.0.0.1", 0))
            direct_probe.setblocking(False)
            await loop.sock_sendto(direct_probe, b"path-control", (ORIGIN, origin.port))
            result, _ = await asyncio.wait_for(loop.sock_recvfrom(direct_probe, 128), 2)
            assert result == b"path-control" and origin.peers == ["127.0.0.1"]
        port = origin.port.to_bytes(2, "big")
        req_head = b"\0\0\0\3" + bytes([len(DOMAIN)]) + DOMAIN + port
        rep_head = b"\0\0\0\1" + socket.inet_aton(ORIGIN) + port
        relay_client = None

        def relay(transport, data, src):
            nonlocal relay_client
            if src == (ORIGIN, origin.port):
                transport.sendto(rep_head + data, relay_client)
            else:
                assert src[0] == FRONT_SOURCE and data.startswith(req_head), (src, data[:32])
                relay_client = src
                transport.sendto(data[len(req_head):], (ORIGIN, origin.port))

        async with endpoint(RELAY, relay) as landing:
            controls, errors = [], []
            state = {"deny": False}

            async def control(reader, writer):
                try:
                    controls.append(writer.get_extra_info("peername")[0])
                    assert await reader.readexactly(3) == b"\5\1\2"
                    writer.write(b"\5\2")
                    assert await reader.readexactly(5) == b"\1\1u\1p"
                    writer.write(b"\1\0")
                    assert await reader.readexactly(10) == bytes.fromhex("05030001000000000000")
                    code = 7 if state["deny"] else 0
                    writer.write(bytes([5, code, 0, 1]) + socket.inet_aton(RELAY)
                                 + landing.port.to_bytes(2, "big"))
                    await writer.drain()
                    try:
                        await reader.read(1)
                    except ConnectionResetError:
                        pass
                except Exception as e:
                    errors.append(e)
                finally:
                    writer.close()

            async with await asyncio.start_server(control, EXIT, 0) as server:
                control_port = server.sockets[0].getsockname()[1]
                for protocol in ("hysteria2", "trojan", "anytls"):
                    quic = protocol == "hysteria2"
                    front_port = unused_port(socket.SOCK_DGRAM if quic else socket.SOCK_STREAM)
                    front_addr = f"127.0.0.1:{front_port}"
                    cfg = {"listen": "127.0.0.1:0", "mode": "fixed-exit",
                           "front": {"protocol": protocol, "server": front_addr, "server_name": "localhost",
                                     "ca_file": str(directory / "ca.pem"), "password": "fixture"},
                           "landing": {"host": EXIT, "port": control_port, "username": "u", "password": "p"}}
                    client_path = directory / "client.json"
                    client_path.write_text(json.dumps(cfg), encoding="utf-8")
                    if quic:
                        ready = unused_port()
                        reference = {"listen": front_addr, "tls": {"cert": "server.pem", "key": "server.key"},
                                     "auth": {"type": "password", "password": "fixture"},
                                     "trafficStats": {"listen": f"127.0.0.1:{ready}"},
                                     "outbounds": [{"name": "front", "type": "direct",
                                                    "direct": {"mode": "4", "bindIPv4": FRONT_SOURCE}}]}
                        binary, argv = args.hysteria, ["server", "-c", "server.json"]
                    else:
                        ready = front_port
                        reference = {"log": {"level": "debug"},
                                     "inbounds": [{"type": protocol, "listen": "127.0.0.1", "listen_port": front_port,
                                                   "users": [{"name": "fixture", "password": "fixture"}],
                                                   "tls": {"enabled": True, "certificate_path": "server.pem",
                                                           "key_path": "server.key"}}],
                                     "outbounds": [{"type": "direct", "tag": "front", "inet4_bind_address": FRONT_SOURCE}],
                                     "route": {"final": "front"}}
                        binary, argv = args.sing_box, ["run", "-c", "server.json"]
                    server_path = directory / "server.json"
                    server_path.write_text(json.dumps(reference), encoding="utf-8")
                    target = f"{DOMAIN.decode()}:{origin.port}"
                    reachable = f"{ORIGIN}:{origin.port}"
                    before = len(origin.peers)
                    async with child(binary, argv, directory, protocol, ready):
                        await driver(args, directory, target)
                        assert origin.peers[before:] == [RELAY] * 3
                        # Make application refusal explicit at SOCKS negotiation.
                        rejected_counters = (len(origin.peers), len(landing.peers), len(controls))
                        state["deny"] = True
                        await driver(args, directory, reachable, refusal=True)
                        state["deny"] = False
                        assert (len(origin.peers), len(landing.peers), len(controls)) == (
                            rejected_counters[0], rejected_counters[1], rejected_counters[2] + 1)
                        front_only = {k: v for k, v in cfg.items() if k != "landing"}
                        front_only["mode"] = "front"
                        client_path.write_text(json.dumps(front_only), encoding="utf-8")
                        before = len(origin.peers)
                        await driver(args, directory, reachable)
                        assert origin.peers[before:] == [FRONT_SOURCE] * 3
                        client_path.write_text(json.dumps(cfg), encoding="utf-8")
                    after = (len(origin.peers), len(landing.peers), len(controls))
                    await driver(args, directory, reachable, refusal=True)
                    assert (len(origin.peers), len(landing.peers), len(controls)) == after
                    assert set(controls) == {FRONT_SOURCE} and not errors, (controls, errors)
                    print(f"PASS {protocol}: 32/1250/3600 byte echoes from {FRONT_SOURCE} for front-only, "
                          f"from {RELAY} for fixed-exit; ASSOCIATE refusal and stopped front: zero bypass")
                    if quic:
                        reference["disableUDP"] = True
                        server_path.write_text(json.dumps(reference), encoding="utf-8")
                        async with child(binary, argv, directory, protocol + "-udp-disabled", ready):
                            await driver(args, directory, reachable, refusal=True)
                        assert (len(origin.peers), len(landing.peers)) == after[:2]
                        print("PASS Hysteria2 server disables UDP at authentication: zero UDP to relay or origin")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for opt in ("rust-tests", "hysteria", "sing-box"):
        parser.add_argument("--" + opt, required=True, type=lambda p: str(Path(p).resolve()))
    parser.add_argument("--openssl", default="openssl")
    with tempfile.TemporaryDirectory(prefix="world-udp-wire-") as tmp:
        asyncio.run(exercise(parser.parse_args(), Path(tmp)))
