"""Check full HTTP/1.1 replies over an independent local AnyTLS implementation.

The origin sends a real response prefix before the client stops writing. Three
more writes, including the terminating bytes, are released only after every
client has seen that prefix. With --first-delay clients instead stop writing
before the first response byte. Run only in an empty Linux network namespace.
"""
import argparse
import asyncio
import hashlib
import json
from pathlib import Path
import tempfile

from world_runtime_bench import CLIENT, PEER, Lab, isolated_peer


def response(index):
    body = hashlib.shake_256(index.to_bytes(4, "big")).digest(131075 + index)
    header = b"HTTP/1.1 200 OK\r\nConnection: close\r\n"
    if index % 2:
        header += b"Transfer-Encoding: chunked\r\nTrailer: X-End\r\n\r\n"
        data = (b"3\r\n" + body[:3] + b"\r\n" + f"{len(body)-3:x}\r\n".encode()
                + body[3:] + b"\r\n0\r\nX-End: complete\r\n\r\n")
    else:
        header += f"Content-Length: {len(body)}\r\n\r\n".encode()
        data = body
    # The first and last chunks on the wire are themselves split.
    return header + data[:4], data[4:32775], data[32775:-1], data[-1:]


async def run(args, root, ns):
    lab = Lab(args, root, ns)
    if args.half_timeout is not None:
        lab.nodes["anytls"]["half-close-timeout"] = args.half_timeout
    first_delay = getattr(args, "first_delay", 0)
    release = asyncio.Event()
    jobs, seen = set(), set()
    failures = []
    disconnected = 0

    async def origin(rd, wr):
        nonlocal disconnected
        task = asyncio.current_task()
        jobs.add(task)
        try:
            assert wr.get_extra_info("peername")[0] == PEER
            start = await rd.readexactly(4)
            if start == b"test":
                wr.write(start)
                await wr.drain()
                return
            assert start == b"GET "
            raw = await rd.readuntil(b"\r\n\r\n")
            path, rest = raw.split(b" ", 1)
            assert path.startswith(b"/") and rest == b"HTTP/1.1\r\nHost: local.test\r\nConnection: close\r\n\r\n"
            index = int(path[1:])
            assert 0 <= index < args.connections and index not in seen
            seen.add(index)
            first, *remaining = response(index)
            if first_delay:
                await release.wait()
                await asyncio.sleep(first_delay)
            wr.write(first)
            await wr.drain()
            await release.wait()
            for part in remaining:
                await asyncio.sleep(args.delay)
                wr.write(part)
                await wr.drain()
        except (OSError, asyncio.IncompleteReadError):
            disconnected += 1
        except Exception as exc:
            failures.append(type(exc).__name__)
        finally:
            wr.close()
            jobs.discard(task)

    ready, prefixes = set(), set()

    async def request(port, index):
        rd, wr = await lab.open(port)
        try:
            wr.write(f"GET /{index} HTTP/1.1\r\nHost: local.test\r\nConnection: close\r\n\r\n".encode())
            await wr.drain()
            first, *remaining = response(index)
            if not first_delay:
                assert await rd.readexactly(len(first)) == first
                prefixes.add(index)
            if args.half_close:
                wr.write_eof()
            ready.add(index)
            if len(ready) == args.connections:
                release.set()
            expected = (first if first_delay else b"") + b"".join(remaining)
            try:
                actual = await rd.read()
            except (OSError, asyncio.IncompleteReadError):
                return False
            assert expected.startswith(actual), "mismatched or reordered HTTP content"
            if first_delay and actual.startswith(first):
                prefixes.add(index)
            return actual == expected
        finally:
            wr.close()

    async with await asyncio.start_server(origin, CLIENT, 0, backlog=1024) as server:
        lab.target = server.sockets[0].getsockname()[1]
        async with asyncio.timeout(first_delay + 3 * args.delay + 30), lab.load_peer("anytls"), \
                lab.proxy(args.engine, "anytls") as (port, _):
            result = await asyncio.gather(*(request(port, n) for n in range(args.connections)))
            if jobs:
                await asyncio.gather(*list(jobs))
            assert len(seen) == len(ready) == args.connections and not failures
            checksum = hashlib.sha256(lab.names[args.engine].read_bytes()).hexdigest()
            print(json.dumps(dict(engine=args.engine, sha256=checksum,
                                  delay=args.delay, halfClose=args.half_close, halfTimeout=args.half_timeout,
                                  seen=len(seen), prefixes=len(prefixes), disconnected=disconnected,
                                  **({"firstDelay": first_delay} if first_delay else {}),
                                  complete=sum(result), fixed=sum(result[::2]), chunked=sum(result[1::2]))))
            if not args.observe:
                assert all(result) and disconnected == 0, "incomplete HTTP response"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("core", "sing-box", "mihomo"):
        parser.add_argument("--" + key, type=lambda p: Path(p).resolve(strict=True), required=key != "mihomo")
    parser.add_argument("--engine", choices=["world", "mihomo"], default="world")
    parser.add_argument("--connections", type=int, default=128)
    parser.add_argument("--half-close", action="store_true")
    parser.add_argument("--half-timeout", type=int)
    parser.add_argument("--delay", type=float, default=.55)
    parser.add_argument("--first-delay", type=float, default=0,
                        help="Pause before the first byte after every client has closed its write half")
    parser.add_argument("--observe", action="store_true", help="Allow missing suffixes in a comparison run")
    parser.set_defaults(mode="load", workers=4, brutal=0)
    args = parser.parse_args()
    if not __debug__ or not 2 <= args.connections <= 512 or not .05 <= args.delay <= 120:
        parser.error("Use assertions, 2 to 512 clients and a delay between 0.05 and 120 seconds")
    if not 0 <= args.first_delay <= 120 or (args.first_delay and not args.half_close):
        parser.error("--first-delay requires --half-close and a delay of 0 to 120 seconds")
    if args.half_timeout is not None and not 0 <= args.half_timeout <= 1800:
        parser.error("Use a half-close timeout between 0 and 1800 seconds")
    if args.engine == "mihomo" and (not args.mihomo or args.half_timeout is not None):
        parser.error("Supply --mihomo and omit the World-only --half-timeout")
    with tempfile.TemporaryDirectory() as tmp, isolated_peer(1500) as ns:
        asyncio.run(run(args, Path(tmp), ns))
