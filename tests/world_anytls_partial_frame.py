"""AnyTLS DATA frames spanning one or more half-close timeouts.

Use a deterministic TLS peer in a fresh network namespace to control record
boundaries. The separate sing-box tests cover forwarding and interoperability.
"""
import argparse
import asyncio
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import tempfile

from world_runtime_bench import CLIENT, PEER, Lab, isolated_peer


DATA, FIN, ACK = 2, 3, 7
ACTIVE, IDLE = 32, 16


def frame(kind, sid, body=b""):
    return struct.pack("!BIH", kind, sid, len(body)) + body


async def run(args, root, ns):
    deadline = 30 if args.default_timeout else 1
    sizes = (17, 513, 16377, 32771, 65535) if args.multi_frame else (32771,)
    interval = deadline * (.60 if args.multi_frame else .40)
    duration = len(sizes) * 4 * interval
    lab = Lab(args, root, ns)
    lab.target = 22121
    dest = b"\x01" + socket.inet_aton(CLIENT) + struct.pack("!H", lab.target)
    node = lab.nodes["anytls"]
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(root/"server.pem", root/"server.key")
    go = asyncio.Event()
    prefixes = asyncio.Queue()
    resume = asyncio.Event()
    senders, failures, clients, alive = [], [], [], set()
    peers = []
    # A full download burst may leave unread ciphertext below TLS. Verify that
    # switching direction cannot discard it, or reorder a later fragmented DATA.
    switched = set()
    all_switched = asyncio.Event()
    prefix_len = 9 * 65535 + 313

    def prefix(key):
        return hashlib.shake_256(b"prefix" + key).digest(prefix_len)

    def turn(key):
        return hashlib.shake_256(b"turn" + key).digest(8193)

    greetings = reused = 0

    def greeting(index):
        return hashlib.shake_256(struct.pack("!H", index)).digest(32779)

    async def check_greetings(port):
        # One request at a time, so later opens can reuse a dedicated TLS
        # connection. The target port identifies the reply before any upload.
        base = lab.target
        try:
            for index in range(1, args.greetings + 1):
                lab.target = base + index
                rd, wr = await lab.open(port)
                try:
                    expected = greeting(index)
                    assert await rd.readexactly(len(expected)) == expected
                    wr.write(b"g")
                    wr.write_eof()
                    assert await rd.read() == b"first-last"
                finally:
                    wr.close()
        finally:
            lab.target = base
        assert greetings == args.greetings and reused >= args.greetings - 1

    def body(key):
        return hashlib.shake_256(key).digest(sum(sizes))

    async def dribble(wr, sid, key, streams):
        await go.wait()
        data = body(key)
        offset = 0
        for size in sizes:
            packet = frame(DATA, sid, data[offset:offset + size])
            # In multi-frame mode even a single new body byte must count.
            ends = (8, 9, len(packet) - 1, len(packet)) if args.multi_frame else (20, 4100, 8200, len(packet))
            pos = 0
            if args.cross_eof and offset == 0:
                # Put a header and one body byte on the wire before the
                # client half-closes. Hold the rest at a strict barrier.
                pos = 8
                if args.bulk_prefix:
                    first = prefix(key)
                    wr.write(b"".join(frame(DATA, sid, first[i:i+65535])
                                       for i in range(0, len(first), 65535)) + packet[:pos])
                else:
                    wr.write(packet[:pos])
                await wr.drain()
                prefixes.put_nowait(key)
                await resume.wait()
                if args.multi_frame:
                    ends = (9, 10, len(packet) - 1, len(packet))
            for end in ends:
                await asyncio.sleep(interval)
                if args.multi_frame and not offset and not pos:
                    # Empty DATA for the idle sibling must *not* reset its clock.
                    for other, number in streams.items():
                        if number >= ACTIVE:
                            wr.write(frame(DATA, other))
                wr.write(packet[pos:end])
                await wr.drain()
                pos = end
            offset += size
        wr.write(frame(FIN, sid))
        await wr.drain()

    async def peer(rd, wr):
        nonlocal greetings, reused
        streams = {}
        returns = {}
        greeted = set()
        alive.add(wr)
        peers.append(streams)
        try:
            auth = await rd.readexactly(34)
            assert auth[:32] == hashlib.sha256(node["password"].encode()).digest()
            await rd.readexactly(int.from_bytes(auth[32:], "big"))
            wr.write(frame(10, 0, b"v=2\n"))
            pending = set()
            while True:
                kind, sid, size = struct.unpack("!BIH", await rd.readexactly(7))
                data = await rd.readexactly(size)
                if kind == 1:
                    pending.add(sid)
                elif kind == DATA and sid in pending:
                    pending.remove(sid)
                    if data == dest:
                        wr.write(frame(ACK, sid))
                    else:
                        greetings += 1
                        assert greetings <= args.greetings
                        assert data == dest[:-2] + struct.pack("!H", 22121 + greetings)
                        greeted.add(sid)
                        # A late reply, ACK and greeting can fill the queue
                        # before the relay has consumed the ACK.
                        stale = frame(DATA, sid - 1, b"old") if sid > 1 else b""
                        reused += int(bool(stale))
                        hello = greeting(greetings)
                        wr.write(stale + frame(ACK, sid) + frame(DATA, sid, hello[:5]) +
                                 frame(DATA, sid, hello[5:13]) + frame(DATA, sid, hello[13:]))
                elif kind == DATA and sid in greeted:
                    assert data == b"g"
                    greeted.remove(sid)
                    wr.write(frame(DATA, sid, b"first-"))
                    await wr.drain()
                    await asyncio.sleep(.003)
                    wr.write(frame(DATA, sid, b"last") + frame(FIN, sid))
                elif kind == DATA and args.bulk_prefix and sid in streams:
                    n = streams[sid]
                    assert n < ACTIVE and n not in switched
                    expected = turn(n.to_bytes(4, "big"))
                    returns[sid] = returns.get(sid, b"") + data
                    assert expected.startswith(returns[sid])
                    if returns[sid] == expected:
                        switched.add(n)
                        if len(switched) == ACTIVE:
                            all_switched.set()
                elif kind == DATA and data == b"test":
                    # Lab.proxy's readiness probe.
                    wr.write(frame(DATA, sid, data) + frame(FIN, sid))
                elif kind == DATA:
                    assert len(data) == 4 and sid not in streams
                    n = int.from_bytes(data, "big")
                    streams[sid] = n
                    wr.write(frame(DATA, sid, data))
                    if n < ACTIVE:
                        senders.append(asyncio.create_task(dribble(wr, sid, data, streams)))
                elif kind == 8:
                    wr.write(frame(9, sid))
                else:
                    assert kind in (0, 3, 4)
                await wr.drain()
        except (asyncio.IncompleteReadError, OSError):
            pass
        except Exception as exc:
            failures.append(type(exc).__name__)
        finally:
            alive.discard(wr)
            wr.close()

    async def receive(n, rd, wr):
        try:
            result = await rd.read()
            elapsed = asyncio.get_running_loop().time() - start
            key = n.to_bytes(4, "big")
            return (len(result), result == (body(key) if n < ACTIVE else b""), elapsed)
        finally:
            wr.close()

    # Create only the listening socket in the lab's peer namespace.
    # Restore the lab's client namespace before starting any tasks.
    with open("/proc/self/ns/net", "rb") as local, open(f"/proc/{ns[2]}/ns/net", "rb") as remote:
        os.setns(remote.fileno())
        try:
            listener = socket.socket()
        finally:
            os.setns(local.fileno())
    listener.bind((PEER, 0))
    async with await asyncio.start_server(peer, sock=listener, ssl=tls) as server:
        node["port"] = server.sockets[0].getsockname()[1]
        if not args.default_timeout:
            node["half-close-timeout"] = deadline
        async with asyncio.timeout(duration + deadline + 15 + args.greetings * .05), \
                lab.proxy("world", "anytls") as (port, _):
            await check_greetings(port)
            for n in range(ACTIVE + IDLE):
                rd, wr = await lab.open(port)
                key = n.to_bytes(4, "big")
                wr.write(key)
                assert await rd.readexactly(4) == key
                clients.append((rd, wr))
            groups = sum(any(k < ACTIVE for k in s.values()) and
                         any(k >= ACTIVE for k in s.values()) for s in peers)
            assert groups == IDLE and len(senders) == ACTIVE
            if args.cross_eof:
                go.set()
                async with asyncio.timeout(10 if args.bulk_prefix else 5):
                    if args.bulk_prefix:
                        async def change_direction(n, pair):
                            rd, wr = pair
                            key = n.to_bytes(4, "big")
                            # Upload after the first 320 KiB, while there may still
                            # be encrypted bytes in the underlying read buffer.
                            first = prefix(key)
                            cut = 320 * 1024 + n
                            assert await rd.readexactly(cut) == first[:cut]
                            wr.write(turn(key))
                            await wr.drain()
                            assert await rd.readexactly(len(first) - cut) == first[cut:]

                        await asyncio.gather(*(change_direction(n, pair)
                                               for n, pair in enumerate(clients[:ACTIVE])))
                        await all_switched.wait()
                    keys = {await prefixes.get() for _ in range(ACTIVE)}
                assert len(keys) == ACTIVE
                # A partial frame must not leak its prefix into the TCP stream.
                probes = [asyncio.create_task(rd.read(1)) for rd, _ in clients[:ACTIVE]]
                done, pending = await asyncio.wait(probes, timeout=.08)
                for task in pending:
                    task.cancel()
                await asyncio.gather(*probes, return_exceptions=True)
                assert not done, "unexpected data or EOF before a whole frame"
            start = asyncio.get_running_loop().time()
            for _, wr in clients:
                wr.write_eof()
            go.set()
            resume.set()
            results = await asyncio.gather(*(receive(i, *pair) for i, pair in enumerate(clients)))
            writes = await asyncio.gather(*senders, return_exceptions=True)
            active, idle = results[:ACTIVE], results[ACTIVE:]
            idle_times = [v[2] for v in idle]
            print(json.dumps(dict(sha256=hashlib.sha256(args.core.read_bytes()).hexdigest(),
                                  active=ACTIVE, idle=IDLE, shared=groups, crossEof=args.cross_eof,
                                  greetings=greetings, reused=reused,
                                  prefixBytes=prefix_len if args.bulk_prefix else 0,
                                  directionChanges=len(switched),
                                  defaultTimeout=args.default_timeout, interval=interval, sizes=sizes,
                                  firstRead=round(min(v[2] for v in active), 3),
                                  lastRead=round(max(v[2] for v in active), 3),
                                  complete=sum(v[1] for v in active),
                                  incompleteBytes=[v[0] for v in active if not v[1]],
                                  idleMin=round(min(idle_times), 3), idleMax=round(max(idle_times), 3),
                                  sendErrors=sum(isinstance(x, Exception) for x in writes),
                                  peerErrors=len(failures))), flush=True)
            assert not failures and all(v[1] for v in idle)
            if not args.observe:
                assert all(v[1] for v in active) and not any(writes)
                assert deadline * .90 < min(idle_times) <= max(idle_times) < deadline * 1.50
                assert all(v[2] >= duration - deadline * .05 for v in active)
    for writer in list(alive):
        writer.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", required=True, type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("--default-timeout", action="store_true", help="Use the native 30-second default")
    parser.add_argument("--multi-frame", action="store_true", help="Send 5 frames over 12 timeout periods")
    parser.add_argument("--cross-eof", action="store_true",
                        help="Start a DATA frame before client EOF, then deliver the remaining pieces")
    parser.add_argument("--bulk-prefix", action="store_true",
                        help="Download over 512 KiB and upload again before half-close")
    parser.add_argument("--greetings", type=int, default=0,
                        help="Check server-first replies and old stream IDs on repeated TLS reuse")
    parser.add_argument("--observe", action="store_true", help="Measure an older build without requiring success")
    parser.set_defaults(mode="load", workers=4, brutal=0, mihomo=None, sing_box=None)
    args = parser.parse_args()
    if args.bulk_prefix and not args.cross_eof:
        parser.error("--bulk-prefix requires --cross-eof")
    if not 0 <= args.greetings <= 4096:
        parser.error("--greetings must be in 0..4096")
    if not __debug__:
        parser.error("Run with assertions enabled")
    with tempfile.TemporaryDirectory() as root, isolated_peer(1500) as ns:
        asyncio.run(run(args, Path(root), ns))
