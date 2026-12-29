"""Exercise a burst of AnyTLS half-closes with an actual local v2 peer.

Run in a new Linux network namespace. The client sees a head before closing
its write half. Only after every client write-half close does the origin release
two more parts. Optionally start a large download before the write-half close
and keep selected readers paused across it.
"""
import argparse
import asyncio
from contextlib import asynccontextmanager
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time

from world_runtime_bench import CLIENT, PEER, Lab, drain, fresh_target, isolated_peer, sample, throughput


async def run(args, root, ns):
    lab = Lab(args, root, ns)
    if args.no_timer or args.half_timeout is not None:
        lab.nodes["anytls"]["half-close-timeout"] = 0 if args.no_timer else args.half_timeout
    release = asyncio.Event()
    preload = asyncio.Event()
    draining = {}
    writing = set()
    preloaded = set()
    seen, jobs = set(), set()
    disconnected = 0
    stalled = set()
    total = args.connections
    blocks_per_stream = 384 if args.pressure_before_eof else 192
    opening = asyncio.Semaphore(min(256, total))

    def front_sessions():
        # This network namespace has exactly one AnyTLS peer.
        suffix = f":{lab.nodes['anytls']['port']:04X}"
        return sum(row[2].endswith(suffix) and row[3] == "01"
                   for table in ("tcp", "tcp6") if (Path("/proc/net") / table).exists()
                   for row in (line.split() for line in
                               (Path("/proc/net") / table).read_text().splitlines()[1:]))

    def slow(n):
        # Limit the large transfers independently of the size of the opening burst.
        start = 16 if args.pressure_before_eof else 0
        return args.backpressure and start <= n < 128 and n % 9 == 3

    def blocks(n):
        if slow(n):
            # More than both TCP windows and the bounded AnyTLS queue. Check
            # each block's offset so duplicates and reordering are observable.
            body = hashlib.shake_256(n.to_bytes(4, "big")).digest(65532)
            for index in range(blocks_per_stream):
                yield index.to_bytes(4, "big") + body

    def payload(n, direction):
        if not args.mixed:
            return b""
        # Per-stream, non-aligned bodies span multiple AnyTLS and TLS records.
        seed = n.to_bytes(4, "big") + bytes((direction,))
        return hashlib.shake_256(seed).digest(131075 + (n % 256) * 13 + direction)

    async def send_blocks(n, writer):
        for chunk in blocks(n):
            writer.write(chunk)
            draining[n] = time.monotonic()
            try:
                await writer.drain()
            finally:
                started = draining.pop(n)
            if time.monotonic() - started > .25:
                stalled.add(n)

    async def origin(reader, writer):
        nonlocal disconnected
        jobs.add(asyncio.current_task())
        writing.add(writer)
        try:
            assert writer.get_extra_info("peername")[0] == PEER
            tag = await reader.readexactly(4)
            n = int.from_bytes(tag, "big")
            assert n < total and n not in seen
            if args.pressure_before_eof and slow(n):
                writer.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
            seen.add(n)
            body = payload(n, 0)
            assert await reader.readexactly(len(body)) == body
            writer.write(tag + b"head")
            await writer.drain()
            if args.pressure_before_eof and slow(n):
                await preload.wait()
                await send_blocks(n, writer)
                preloaded.add(n)
            await release.wait()
            await asyncio.sleep(args.delay + ((total - n) % 9 * .012 if args.mixed else 0))
            writer.write(tag + b"part2" + payload(n, 1))
            await writer.drain()
            if not args.pressure_before_eof:
                await send_blocks(n, writer)
            await asyncio.sleep(.55)
            writer.write(tag + b"tail")
            await writer.drain()
        except OSError:
            disconnected += 1
        finally:
            writer.close()

    @asynccontextmanager
    async def serving():
        async with await asyncio.start_server(origin, CLIENT, 0, backlog=512) as server:
            try:
                yield server
            except BaseException:
                # Server.wait_closed also waits for accepted clients. On a
                # timed-out barrier those tasks may still be waiting for us.
                for task in jobs:
                    if not task.done():
                        task.cancel()
                for writer in writing:
                    if not writer.is_closing() or writer.transport.get_write_buffer_size():
                        writer.transport.abort()
                await asyncio.gather(*jobs, return_exceptions=True)
                raise

    async def prepare(port, n):
        async with opening:
            return await exchange_head(port, n)

    async def exchange_head(port, n):
        rd, wr = await lab.open(port)
        if args.pressure_before_eof and slow(n):
            wr.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        tag = n.to_bytes(4, "big")
        wr.write(tag + payload(n, 0))
        await wr.drain()
        assert await rd.readexactly(8) == tag + b"head"
        if slow(n):
            wr.transport.pause_reading()
        return rd, wr

    async def check_blocks(n, rd):
        for chunk in blocks(n):
            if await rd.readexactly(len(chunk)) != chunk:
                return False
        return True

    async def check(n, rd, wr):
        tag = n.to_bytes(4, "big")
        try:
            if slow(n):
                await asyncio.sleep(args.delay + 2.25)
                wr.transport.resume_reading()
            elif args.mixed and n % 7 == 0:
                await asyncio.sleep(args.delay + 1.25)
            if args.pressure_before_eof and not await check_blocks(n, rd):
                return False
            expected = tag + b"part2" + payload(n, 1)
            if await rd.readexactly(len(expected)) != expected:
                return False
            if not args.pressure_before_eof and not await check_blocks(n, rd):
                return False
            return await rd.readexactly(8) == tag + b"tail" and await rd.read(1) == b""
        except (OSError, asyncio.IncompleteReadError):
            return False
        finally:
            wr.close()

    async with fresh_target(lab), lab.peer(), lab.proxy(args.engine, "anytls") as (port, proc):
        echo_port = lab.target
        async with serving() as listener:
            lab.target = listener.sockets[0].getsockname()[1]
            # A paused client can hold up the preloaded body for a full
            # delay. Only after that write drains does the origin start
            # its own delay before sending the remaining segments.
            waits = 2 if args.pressure_before_eof else 1
            async with asyncio.timeout(waits * args.delay + 18):
                stalled_before = 0
                if args.pressure_before_eof:
                    # Occupy the dedicated slots before admitting any slow reader.
                    pairs = await asyncio.gather(*(prepare(port, n) for n in range(16)))
                    pairs.extend(await asyncio.gather(*(prepare(port, n) for n in range(16, total))))
                    preload.set()
                    async with asyncio.timeout(6):
                        pending = sum(map(slow, range(total)))
                        while stalled_before + len(preloaded) < pending:
                            await asyncio.sleep(.05)
                            stalled_before = sum(time.monotonic() - t > .25 for t in draining.values())
                else:
                    pairs = await asyncio.gather(*(prepare(port, n) for n in range(total)))
                preloaded_before = len(preloaded)
                for _, wr in pairs:
                    wr.write_eof()
                await asyncio.sleep(.1)
                half_closed = sample(proc)
                bulk = []
                sessions = [front_sessions()]
                if args.path_delay:
                    # Both ends are created by isolated_peer in otherwise empty
                    # network namespaces. Keep every original response pending.
                    for enter, dev in (([], "wc1"), (lab.enter, "ws1")):
                        subprocess.run([*enter, "tc", "qdisc", "add", "dev", dev, "root",
                                        "netem", "limit", "10000", "delay",
                                        f"{args.path_delay}ms"], check=True, timeout=5)
                if args.during_wait:
                    # Keep all delayed replies outstanding while other streams
                    # on this same proxy transfer checked payloads to the echo site.
                    lab.target = echo_port
                    for streams in ((4, 8, 16) if args.path_delay else (4, 8)):
                        mib = 48 if args.path_delay else 96
                        bulk.append(await throughput(lab, port, proc, streams, mib))
                        sessions.append(front_sessions())
                release.set()
                complete = sum(await asyncio.gather(
                    *(check(n, *pair) for n, pair in enumerate(pairs))))
                await asyncio.gather(*jobs)
                await asyncio.sleep(.45)
            initial = sample(proc)
            settled = None
            if args.wait_drain:
                # Include the readiness probe and background bulk transfers.
                # The core stays alive until the echo site has seen their EOF.
                pending = lab.active
                # The local OS can keep a fully closed client's TCP state
                # alive for some time after FIN. A half-closed client may
                # still be reading at the same point in time.
                grace = 35
                if args.no_timer:
                    fin_wait = int(Path("/proc/sys/net/ipv4/tcp_fin_timeout").read_text())
                    grace = max(120, fin_wait + 60)
                seconds = await drain(lab, timeout=grace)
                await asyncio.sleep(.15)
                settled = dict(pending=pending, seconds=seconds, remaining=lab.active,
                               process=sample(proc))
                assert not lab.active
            print(json.dumps(dict(engine=args.engine, delay=args.delay, no_timer=args.no_timer,
                                  expected=total, seen=len(seen), complete=complete,
                                  mixed=args.mixed, halfClosed=half_closed, bulk=bulk,
                                  pathDelayMs=args.path_delay, sessions=sessions,
                                  slow=sum(map(slow, range(total))), stalled=len(stalled),
                                  stalledBeforeEof=stalled_before, preloadedBeforeEof=preloaded_before,
                                  slowMiB=blocks_per_stream // 16 if args.backpressure else 0,
                                  halfTimeout=args.half_timeout,
                                  missing=total-complete, peerClosed=disconnected,
                                  invalid=lab.invalid, after450ms=initial, settled=settled,
                                  sha256=hashlib.sha256(lab.names[args.engine].read_bytes()).hexdigest())),
                  flush=True)
            assert len(seen) == total and not lab.invalid
            if not args.observe:
                assert complete == total and not disconnected
                if args.pressure_before_eof:
                    assert stalled_before, "no origin writer stalled before client EOF"
                if args.backpressure:
                    assert stalled, "no origin writer experienced the intended backpressure"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", required=True, type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("--sing-box", required=True, type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("--mihomo", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("--engine", choices=["world", "mihomo"], default="world")
    parser.add_argument("--delay", type=float, default=1.2)
    parser.add_argument("--observe", action="store_true", help="Report incomplete responses without failing")
    parser.add_argument("--no-timer", action="store_true", help="Test World half-close-timeout=0")
    parser.add_argument("--half-timeout", type=int, help="Explicit World half-close timeout in seconds")
    parser.add_argument("--backpressure", action="store_true",
                        help="Pause selected readers while the origin sends 12 MiB per slow stream")
    parser.add_argument("--pressure-before-eof", action="store_true",
                        help="Begin 24 MiB per slow reader and wait for backpressure before client EOF")
    parser.add_argument("--connections", type=int, default=128, help="Concurrent half-closed streams")
    parser.add_argument("--wait-drain", action="store_true",
                        help="Observe release of background echo connections, including with --no-timer")
    parser.add_argument("--during-wait", action="store_true",
                        help="Verify 4- and 8-stream bulk echoes before releasing the delayed replies")
    parser.add_argument("--path-delay", type=int, choices=range(1, 9), default=0,
                        help="Add this many ms each way after the burst, then test 4/8/16 streams")
    parser.add_argument("--mixed", action="store_true",
                        help="Use distinct multi-frame bodies, jitter and staggered readers")
    parser.set_defaults(mode="load", workers=4, brutal=0)
    args = parser.parse_args()
    if not __debug__ or not .35 < args.delay <= 120:
        parser.error("Run with assertions enabled and a delay in (0.35, 120] seconds")
    if not 1 <= args.connections <= 4096:
        parser.error("Use 1 to 4096 half-closed streams")
    if args.path_delay and not args.during_wait:
        parser.error("Use --during-wait with --path-delay")
    if args.wait_drain and args.half_timeout is not None:
        parser.error("For drain checks, use the default half-close timeout or --no-timer")
    if args.pressure_before_eof:
        args.backpressure = True
    if args.backpressure and args.connections < 32:
        parser.error("Backpressure tests need at least 32 streams")
    if args.half_timeout is not None and (args.no_timer or not 1 <= args.half_timeout <= 1800):
        parser.error("Use one half-close timeout of 1 to 1800 seconds or --no-timer")
    if args.engine == "mihomo" and (not args.mihomo or args.no_timer or args.half_timeout is not None):
        parser.error("Mihomo comparison requires --mihomo and default node options")
    with tempfile.TemporaryDirectory() as root, isolated_peer(1500) as ns:
        asyncio.run(run(args, Path(root), ns))
