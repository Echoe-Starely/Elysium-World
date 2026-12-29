"""Check native Shadowsocks TCP reads on both sides of the prefetch boundary.

Run in a private Linux network namespace. The server sends a greeting without
waiting for application bytes, then splits each connection's unique reply.
"""
import argparse
import asyncio
import hashlib
import json
from pathlib import Path
import tempfile

from world_runtime_bench import CLIENT, PEER, Lab, fresh_target, isolated_peer, sample


SIZES = (1, 7, 32, 463, 478, 511, 512, 513, 1023, 4096, 16383, 65543)


def body(tag, size, direction):
    return hashlib.shake_256(tag + bytes([direction])).digest(size)


async def run(args, root, ns):
    lab = Lab(args, root, ns)
    jobs = []
    seen = set()

    async def origin(rd, wr):
        tag = len(jobs).to_bytes(4, "big")
        jobs.append(asyncio.current_task())
        try:
            assert wr.get_extra_info("peername")[0] == PEER
            wr.write(tag + body(tag, 32, 0))
            await wr.drain()
            for size in SIZES:
                request = await rd.readexactly(size)
                assert request == body(tag, size, 1)
                reply = body(tag, size, 2)
                if size > 1:
                    # Vary the cut around the small encrypted-record buffer.
                    cut = min(size - 1, 511)
                    wr.write(reply[:cut])
                    await wr.drain()
                    await asyncio.sleep(.012)
                    wr.write(reply[cut:])
                else:
                    wr.write(reply)
                await wr.drain()
        finally:
            wr.close()
            await wr.wait_closed()

    async def connection(port):
        rd, wr = await lab.open(port)
        try:
            tag = await rd.readexactly(4)
            assert tag not in seen and int.from_bytes(tag, "big") < args.connections
            seen.add(tag)
            assert await rd.readexactly(32) == body(tag, 32, 0)
            for size in SIZES:
                wr.write(body(tag, size, 1))
                await wr.drain()
                assert await rd.readexactly(size) == body(tag, size, 2)
            assert await rd.read(1) == b""
        finally:
            wr.close()
            await wr.wait_closed()

    async with fresh_target(lab), lab.peer(), lab.proxy(args.engine, "ss") as (port, proc):
        async with await asyncio.start_server(origin, CLIENT, 0, backlog=512) as listener:
            lab.target = listener.sockets[0].getsockname()[1]
            async with asyncio.timeout(30):
                await asyncio.gather(*(connection(port) for _ in range(args.connections)))
                await asyncio.gather(*jobs)
                await asyncio.sleep(.45)
            assert len(jobs) == len(seen) == args.connections and not lab.invalid
            print(json.dumps(dict(engine=args.engine, connections=len(seen), sizes=SIZES,
                                  verified=len(seen)*len(SIZES), invalid=lab.invalid,
                                  after450ms=sample(proc), serverFirst=True,
                                  sha256=hashlib.sha256(lab.names[args.engine].read_bytes()).hexdigest())))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", required=True, type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("--sing-box", required=True, type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("--mihomo", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("--engine", choices=["world", "mihomo"], default="world")
    parser.add_argument("--connections", type=int, default=128)
    parser.set_defaults(mode="load", workers=4, brutal=0)
    args = parser.parse_args()
    if not __debug__ or not 1 <= args.connections <= 512:
        parser.error("Use assertions and 1 to 512 connections")
    if args.engine == "mihomo" and not args.mihomo:
        parser.error("Mihomo comparison requires --mihomo")
    with tempfile.TemporaryDirectory() as root, isolated_peer(1500) as ns:
        asyncio.run(run(args, Path(root), ns))
