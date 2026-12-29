"""Run the Rust TCP data plane against the official Hysteria 2 server on loopback.

Python 3.11+: python tests/world_core_hy2_smoke.py --core PATH --hysteria PATH [--openssl PATH] [--plain]
All certificates, identities, traffic, and configuration belong to this test.
"""

import argparse
import asyncio
import base64
from contextlib import asynccontextmanager, closing
import ipaddress
import json
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile


LOOPBACK = "127.0.0.1"
SUCCESS = bytes.fromhex("050000017f0000010000")


def unused_port(kind=socket.SOCK_STREAM):
    with closing(socket.socket(socket.AF_INET, kind)) as sock:
        sock.bind((LOOPBACK, 0))
        return sock.getsockname()[1]


def certificates(directory, openssl, dns_names=("localhost",)):
    def run(*args):
        subprocess.run([openssl, *args], cwd=directory, check=True, capture_output=True)

    key_options = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    run("req", "-x509", *key_options, "-sha256", "-days", "1", "-subj", "/CN=Fixture CA",
        "-keyout", "ca.key", "-out", "ca.pem", "-addext", "basicConstraints=critical,CA:TRUE")
    run("req", *key_options, "-subj", "/CN=localhost", "-keyout", "server.key", "-out", "server.csr")
    (directory / "extensions").write_text(
        "subjectAltName=" + ",".join("DNS:" + name for name in dns_names)
        + "\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n"
    )
    run("x509", "-req", "-in", "server.csr", "-days", "1", "-sha256", "-CA", "ca.pem",
        "-CAkey", "ca.key", "-CAcreateserial", "-out", "server.pem", "-extfile", "extensions")


async def copy_stream(reader, writer):
    while data := await reader.read(16384):
        writer.write(data)
        await writer.drain()
    if writer.can_write_eof():
        writer.write_eof()


async def address(reader, kind):
    if kind == 3:
        size = (await reader.readexactly(1))[0]
        return (await reader.readexactly(size)).decode("ascii")
    sizes = {1: 4, 4: 16}
    return str(ipaddress.ip_address(await reader.readexactly(sizes[kind])))


class CounterServer:
    def __init__(self, handler, tls=None):
        self.handler = handler
        self.tls = tls
        self.accepted = 0
        self.tasks = set()
        self.errors = []

    async def handle(self, reader, writer):
        task = asyncio.current_task()
        self.tasks.add(task)
        self.accepted += 1
        try:
            await self.handler(reader, writer)
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        except Exception as error:
            self.errors.append(error)
        finally:
            writer.close()
            self.tasks.discard(task)

    async def __aenter__(self):
        tls_options = {"ssl": self.tls, "ssl_shutdown_timeout": 1} if self.tls else {}
        self.server = await asyncio.start_server(self.handle, LOOPBACK, 0, **tls_options)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, kind, value, traceback):
        self.server.close()
        tasks = list(self.tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await self.server.wait_closed()
        if self.errors and kind is None:
            raise self.errors[0]


class SocksPeer(CounterServer):
    """Independent SOCKS tap. Only the explicitly configured local targets can be dialed."""

    def __init__(self, allowed_ports, credentials=None, allowed_hosts=(LOOPBACK,)):
        super().__init__(self.serve_socks)
        self.allowed_ports = allowed_ports
        self.credentials = credentials
        self.allowed_hosts = allowed_hosts
        self.targets = []
        self.delayed_port = None

    async def serve_socks(self, reader, writer):
        version, count = await reader.readexactly(2)
        methods = await reader.readexactly(count)
        method = 2 if self.credentials else 0
        if version != 5 or method not in methods:
            raise ValueError("unexpected SOCKS authentication methods")
        writer.write(bytes([5, method]))
        if self.credentials:
            version, size = await reader.readexactly(2)
            user = await reader.readexactly(size)
            size = (await reader.readexactly(1))[0]
            password = await reader.readexactly(size)
            valid = version == 1 and (user, password) == self.credentials
            writer.write(bytes([1, 0 if valid else 1]))
            await writer.drain()
            if not valid:
                return
        version, command, reserved, kind = await reader.readexactly(4)
        host = await address(reader, kind)
        port = int.from_bytes(await reader.readexactly(2), "big")
        self.targets.append((host, port))
        if port == self.delayed_port and host == LOOPBACK:
            # Hold just this upstream CONNECT response while other streams can make progress.
            await reader.read()
            return
        if (version, command, reserved) != (5, 1, 0) or host not in self.allowed_hosts or port not in self.allowed_ports:
            writer.write(bytes.fromhex("05020001000000000000"))
            await writer.drain()
            return
        upstream, outbound = await asyncio.open_connection(LOOPBACK, port)
        try:
            writer.write(SUCCESS)
            await writer.drain()
            await asyncio.gather(copy_stream(reader, outbound), copy_stream(upstream, writer))
        finally:
            outbound.close()


async def echo(reader, writer):
    while data := await reader.read(16384):
        writer.write(data)
        await writer.drain()


async def check_http_landings(directory, gateway, origin, core):
    async def serve_http(reader, writer):
        header = await reader.readuntil(b"\r\n\r\n")
        lines = header.split(b"\r\n")
        assert lines[0] == f"CONNECT {LOOPBACK}:{origin.port} HTTP/1.1".encode()
        headers = {k.strip().lower(): v.strip() for k, v in (h.split(b":", 1) for h in lines[1:] if h)}
        assert headers[b"proxy-authorization"] == b"Basic " + base64.b64encode(b"test:fixture")
        upstream, outbound = await asyncio.open_connection(LOOPBACK, origin.port)
        try:
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            await asyncio.gather(copy_stream(reader, outbound), copy_stream(upstream, writer))
        finally:
            outbound.close()

    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(directory / "server.pem", directory / "server.key")
    for protocol in ("http", "https"):
        async with CounterServer(serve_http, tls if protocol == "https" else None) as peer:
            gateway.allowed_ports.add(peer.port)
            config = {"protocol": protocol, "host": LOOPBACK, "port": peer.port,
                      "username": "test", "password": "fixture"}
            if protocol == "https":
                config.update(server_name="localhost", ca_file=str(directory / "ca.pem"))
            before_targets, before_origin = len(gateway.targets), origin.accepted
            async with core(protocol, "fixed-exit", config) as port:
                reader, writer = await connects(port, origin.port)
                try:
                    await transfer(reader, writer, protocol.encode() + b"\n")
                finally:
                    writer.close()
            assert gateway.targets[before_targets:] == [(LOOPBACK, peer.port)]
            assert peer.accepted == 1 and origin.accepted == before_origin + 1
            if protocol == "https":
                async with core("bad-landing-name", "fixed-exit", {**config, "server_name": "invalid.test"}) as port:
                    await refused(port, origin.port)
                assert gateway.targets[before_targets:] == [(LOOPBACK, peer.port)] * 2
                assert peer.accepted == 1 and origin.accepted == before_origin + 1
            gateway.allowed_ports.remove(peer.port)


async def stop(process):
    if process.returncode is None:
        process.terminate()
        try:
            await asyncio.wait_for(process.wait(), 3)
        except asyncio.TimeoutError:
            process.kill()
            await process.wait()


@asynccontextmanager
async def child(exe, args, directory, name, ready_port):
    log = directory / (name + ".log")
    with log.open("wb") as stream:
        proc = await asyncio.create_subprocess_exec(
            exe, *args, cwd=directory, stdin=subprocess.DEVNULL, stdout=stream, stderr=stream,
        )
        try:
            for _ in range(120):
                if proc.returncode is not None:
                    raise RuntimeError(f"{name} exited with {proc.returncode}: {log.read_text(errors='replace')[-1600:]}")
                try:
                    _, writer = await asyncio.open_connection(LOOPBACK, ready_port)
                    writer.close()
                    await writer.wait_closed()
                    break
                except OSError:
                    await asyncio.sleep(0.05)
            else:
                raise RuntimeError(f"{name} did not start")
            yield proc
        except Exception as error:
            error.add_note(f"{name} log tail:\n{log.read_text(errors='replace')[-1600:]}")
            raise
        finally:
            await stop(proc)


async def request(proxy_port, origin_port, host=LOOPBACK):
    reader, writer = await asyncio.open_connection(LOOPBACK, proxy_port)
    return await negotiate(reader, writer, origin_port, host)


async def negotiate(reader, writer, origin_port, host):
    try:
        writer.write(bytes.fromhex("050100"))
        if await reader.readexactly(2) != bytes.fromhex("0500"):
            raise ValueError("entry refused the local SOCKS greeting")
        try:
            literal = ipaddress.ip_address(host)
        except ValueError:
            name = host.encode("ascii")
            destination = bytes([3, len(name)]) + name
        else:
            destination = bytes([1 if literal.version == 4 else 4]) + literal.packed
        writer.write(bytes.fromhex("050100") + destination + origin_port.to_bytes(2, "big"))
        version, status, reserved, kind = await reader.readexactly(4)
        assert (version, reserved) == (5, 0)
        await address(reader, kind)
        await reader.readexactly(2)
        return status, reader, writer
    except BaseException:
        writer.close()
        raise


async def connects(proxy_port, origin_port, host=LOOPBACK):
    status, reader, writer = await request(proxy_port, origin_port, host)
    if status:
        writer.close()
        raise AssertionError(f"expected a connected stream, got SOCKS status {status}")
    return reader, writer


async def refused(proxy_port, origin_port):
    status, _, writer = await asyncio.wait_for(request(proxy_port, origin_port), 8)
    writer.close()
    assert status != 0, "fixed-exit request incorrectly reported success"


async def transfer(reader, writer, payload):
    writer.write(payload)
    await writer.drain()
    assert await reader.readexactly(len(payload)) == payload


async def online(port):
    reader, writer = await asyncio.open_connection(LOOPBACK, port)
    try:
        writer.write(b"GET /online HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        response = await reader.read()
        headers, body = response.split(b"\r\n\r\n", 1)
        assert b" 200 " in headers.splitlines()[0], headers
        return sum(json.loads(body).values())
    finally:
        writer.close()


async def exercise(args, directory):
    certificates(directory, args.openssl)
    quic_port = unused_port(socket.SOCK_DGRAM)
    stats_port = unused_port()
    reference_path = directory / "reference.yaml"
    front = {"server": f"{LOOPBACK}:{quic_port}", "server_name": "localhost",
             "ca_file": str(directory / "ca.pem"), "password": "front-test"}
    domain = "only-the-landing-resolves.invalid"
    async with CounterServer(echo) as origin, SocksPeer({origin.port}, (b"test", b"fixture"), (domain,)) as landing:
        async with SocksPeer({origin.port, landing.port}) as gateway:
            reference = {
                "listen": front["server"], "tls": {"cert": "server.pem", "key": "server.key"},
                "auth": {"type": "password", "password": front["password"]},
                "trafficStats": {"listen": f"{LOOPBACK}:{stats_port}"},
                "outbounds": [{"name": "observer", "type": "socks5", "socks5": {"addr": f"{LOOPBACK}:{gateway.port}"}}],
            }
            if not args.plain:
                front["salamander"] = "obfs-fixture-key"
                reference["obfs"] = {"type": "salamander", "salamander": {"password": front["salamander"]}}
            reference_path.write_text(json.dumps(reference), encoding="utf-8")
            landing_config = {"host": LOOPBACK, "port": landing.port, "username": "test", "password": "fixture"}

            @asynccontextmanager
            async def core(label, mode, exit_config=None, overrides=None):
                port = unused_port()
                config = {"mode": mode, "listen": f"{LOOPBACK}:{port}", "front": {**front, **(overrides or {})},
                          "connect_timeout_ms": 2500}
                if exit_config is not None:
                    config["landing"] = exit_config
                path = directory / (label + ".json")
                path.write_text(json.dumps(config), encoding="utf-8")
                async with child(args.core, [str(path)], directory, label, port):
                    yield port

            options = ["server", "--disable-update-check", "-c", str(reference_path)]
            async with child(args.hysteria, options, directory, "reference", stats_port) as reference_process:
                async with core("single", "front") as port:
                    streams = await asyncio.gather(*(connects(port, origin.port) for _ in range(3)))
                    try:
                        for index, (reader, writer) in enumerate(streams):
                            await transfer(reader, writer, f"single-{index}".encode())
                        assert await online(stats_port) == 1, "simultaneous streams did not share one QUIC session"
                        gateway.delayed_port = unused_port()
                        waiting = asyncio.create_task(refused(port, gateway.delayed_port))
                        try:
                            for _ in range(4):
                                await transfer(*streams[0], b"healthy-stream-during-slow-open")
                                await asyncio.sleep(0.3)
                            await waiting
                        finally:
                            waiting.cancel()
                            await asyncio.gather(waiting, return_exceptions=True)
                        await transfer(*streams[0], b"still-healthy")
                        reader, writer = await connects(port, origin.port)
                        try:
                            await transfer(reader, writer, b"new-stream-on-known-healthy-front")
                            assert await online(stats_port) == 1, "one stalled target retired a healthy shared front"
                        finally:
                            writer.close()
                    finally:
                        for _, writer in streams:
                            writer.close()
                    assert gateway.targets == [(LOOPBACK, origin.port)] * 3 + [(LOOPBACK, gateway.delayed_port), (LOOPBACK, origin.port)]
                    assert (landing.accepted, origin.accepted) == (0, 4)
                for label, overrides in (("bad-cert-name", {"server_name": "invalid.test"}),
                                         ("bad-front-password", {"password": "incorrect"})):
                    async with core(label, "fixed-exit", landing_config, overrides) as port:
                        await refused(port, origin.port)
                        assert (len(gateway.targets), landing.accepted, origin.accepted) == (5, 0, 4)
                async with core("bad-landing-auth", "fixed-exit", {**landing_config, "password": "incorrect"}) as port:
                    await refused(port, origin.port)
                    assert gateway.targets[5:] == [(LOOPBACK, landing.port)]
                    assert (landing.accepted, landing.targets, origin.accepted) == (1, [], 4)
                await check_http_landings(directory, gateway, origin, core)
                before_gateway, before_origin = gateway.accepted, origin.accepted
                async with core("double", "fixed-exit", landing_config) as port:
                    reader, writer = await connects(port, origin.port, domain)
                    try:
                        await transfer(reader, writer, b"fixed-exit")
                    finally:
                        writer.close()
                    assert gateway.targets[before_gateway:] == [(LOOPBACK, landing.port)]
                    assert landing.targets == [(domain, origin.port)]
                    assert (landing.accepted, origin.accepted) == (2, before_origin + 1)
                    await stop(reference_process)
                    await refused(port, origin.port)
                    assert (gateway.accepted, landing.accepted, origin.accepted) == (before_gateway + 1, 2, before_origin + 1)
                    async with child(args.hysteria, options, directory, "restarted-reference", stats_port):
                        restart_ready = asyncio.get_running_loop().time()
                        async with asyncio.timeout(25):
                            while True:
                                status, reader, writer = await request(port, origin.port, domain)
                                if status == 0:
                                    try:
                                        await transfer(reader, writer, b"after-front-restart")
                                    finally:
                                        writer.close()
                                    break
                                writer.close()
                                await asyncio.sleep(0.2)
                        recovery_seconds = asyncio.get_running_loop().time() - restart_ready
                        assert gateway.targets[before_gateway:] == [(LOOPBACK, landing.port)] * 2
                        assert landing.targets == [(domain, origin.port)] * 2
                        assert (landing.accepted, origin.accepted) == (3, before_origin + 2)
    transport = "plain QUIC" if args.plain else "Salamander"
    print(f"PASS official Hysteria2 ({transport}): 3 concurrent single-front streams, 1 QUIC session retained across a stalled target; "
          "authenticated SOCKS5/HTTP/HTTPS fixed exits; wrong front/landing certificates or passwords and "
          "stopped front failed closed with zero direct origin or landing connections; "
          f"same core recovered its fixed exit {recovery_seconds:.2f}s after the restarted front became ready")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", type=lambda p: str(Path(p).resolve(strict=True)), required=True)
    parser.add_argument("--hysteria", type=lambda p: str(Path(p).resolve(strict=True)), required=True)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--plain", action="store_true", help="exercise the unobfuscated QUIC socket")
    with tempfile.TemporaryDirectory(prefix="world-core-interop-") as temp:
        asyncio.run(asyncio.wait_for(exercise(parser.parse_args(), Path(temp)), 70))
