"""World forwarding tests with an optional local reference. Requires an empty Linux network namespace.

Use unshare -n -- python3 -B tests/world_runtime_bench.py --help.
The peer, certificates and payloads are generated locally. No default route.
"""
import argparse
import asyncio
from collections import Counter
from contextlib import asynccontextmanager, AsyncExitStack, suppress
import hashlib
import json
import math
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

from world_core_hy2_smoke import certificates, connects, unused_port
from world_protocol_interop import CLIENT, PEER, TPROXY_PORT, isolated_peer, transparent_network, variants

now = time.monotonic


def emit(event, **values):
    print(json.dumps(dict(event=event, **values), sort_keys=True), flush=True)


def sample(proc):
    d = Path("/proc") / str(proc.pid)
    cpu = (d / "stat").read_text().rsplit(")", 1)[1].split()
    vals = {p[0]: int(p[1]) for p in map(str.split, (d / "status").read_text().splitlines())
            if p[0] in ("VmRSS:", "VmHWM:", "Threads:")}
    return dict(rss=vals["VmRSS:"], hwm=vals["VmHWM:"], threads=vals["Threads:"],
                fd=len(list((d / "fd").iterdir())),
                cpu=(int(cpu[11]) + int(cpu[12])) / os.sysconf("SC_CLK_TCK"))


def stats(data):
    a = sorted(data)
    return {f"p{p}": round(1000*a[math.ceil(len(a)*p/100)-1], 3) if a else None for p in (50, 95, 99)}


@asynccontextmanager
async def launch(cmd, home, cpus):
    env = dict(os.environ, SSL_CERT_FILE=str(home / "ca.pem"),
               TOKIO_WORKER_THREADS=str(len(cpus)), GOMAXPROCS=str(len(cpus)))
    log = tempfile.TemporaryFile(dir=home)
    proc = await asyncio.create_subprocess_exec(
        "taskset", "-c", ",".join(map(str, cpus)), *cmd, cwd=home, env=env,
        stdout=log, stderr=log)
    try:
        await asyncio.sleep(.2)
        if proc.returncode is not None:
            log.seek(0)
            raise RuntimeError(f"{Path(cmd[0]).name} failed to start: {log.read(320)!r}")
        yield proc
        assert proc.returncode is None, f"child exited during run ({proc.returncode})"
    finally:
        if proc.returncode is None:
            proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), 3)
            except TimeoutError:
                proc.kill()
                await proc.wait()
        log.close()


class Lab:
    def __init__(self, args, root, enter):
        self.args, self.root, self.enter = args, root, enter
        self.cpus = sorted(os.sched_getaffinity(0))
        self.origins = self.invalid = self.active = 0
        self.names = {"world": args.core}
        if getattr(args, "mihomo", None) is not None:
            self.names["mihomo"] = args.mihomo
        self.targets = set()
        self.inbound = []
        self.nodes = {}
        certificates(root, "openssl")
        for idx, (name, node, inbound) in enumerate(variants(root)):
            if name not in ("aes-128-gcm", "hy2", "trojan-tcp", "anytls", "tuic"):
                continue
            name = {"aes-128-gcm": "ss", "trojan-tcp": "trojan"}.get(name, name)
            if name == "hy2":
                node.pop("up")
                node.pop("down")
                if args.brutal:
                    node.update(up=args.brutal, down=args.brutal)
            if name in ("hy2", "tuic") and getattr(args, "peer_initial_size", None):
                # sing-box takes the QUIC UDP payload size, not the IP link MTU.
                inbound["initial_packet_size"] = args.peer_initial_size
            port = 24800 + idx
            inbound.update(listen=PEER, listen_port=port, tag=name)
            node.update(name="Exit", server=PEER, port=port, udp=True)
            self.inbound.append(inbound)
            self.nodes[name] = node
        # Leave source port selection to connect(2). Explicit bind(IP, 0)
        # reserves a port across all targets, even those in later runs.
        config = {"log": {"disabled": True}, "inbounds": self.inbound,
                  "outbounds": [dict(type="direct", tag="egress")],
                  "route": dict(final="egress")}
        if args.mode == "udp":
            config["outbounds"][0]["inet4_bind_address"] = PEER
        self.peer_config = config
        self.test_port = 16000
        (root/"ref.json").write_text(json.dumps(config))

    def load_peer(self, kind):
        # A fresh origin alone leaves the front TCP tuple in TIME_WAIT.
        # Rotate the synthetic listener too, including between engines.
        self.test_port += 1
        if self.test_port >= 32768:
            raise ValueError("too many load trials for the fixture port range")
        node = self.nodes[kind]
        node["port"] = self.test_port
        inbound = next(i for i in self.inbound if i["tag"] == kind)
        config = dict(self.peer_config, inbounds=[dict(inbound, listen_port=self.test_port)])
        (self.root/"ref.json").write_text(json.dumps(config))
        return self.peer()

    def peer(self):
        return launch([*self.enter, self.args.sing_box, "run", "-c", "ref.json"], self.root, self.cpus[-4:])

    async def echo(self, rd, wr):
        self.active += 1
        try:
            if wr.get_extra_info("peername")[0] != PEER:
                self.invalid += 1
                return
            self.origins += 1
            while buf := await rd.read(131072):
                wr.write(buf)
                await wr.drain()
        except OSError:
            pass
        finally:
            self.active -= 1
            wr.close()

    @asynccontextmanager
    async def proxy(self, engine, kind, offset=0):
        # The kernel can reuse a released port in later repetitions. Give
        # each launch its own config and control socket regardless of port.
        d = Path(tempfile.mkdtemp(prefix=f"{engine}-{kind}-", dir=self.root))
        port = unused_port()
        profile = {"proxies": [self.nodes[kind]], "rules": ["MATCH,Exit"]}
        if engine == "world":
            (d/"profile.json").write_text(json.dumps(profile))
            boot = dict(listen=f"127.0.0.1:{port}", control_socket=str(d/"ctrl"),
                        profiles={"test": "profile.json"}, active="test")
            if self.args.mode == "udp":
                boot.update(transparent_listen=[f"127.0.0.1:{TPROXY_PORT}", f"[::1]:{TPROXY_PORT}"],
                            transparent_udp=True)
            (d/"boot.json").write_text(json.dumps(boot))
            cmd = [self.names[engine], d/"boot.json"]
        else:
            profile.update({"mode": "rule", "socks-port": port, "log-level": "silent"})
            if self.args.mode == "udp":
                profile.update({"tproxy-port": TPROXY_PORT, "allow-lan": True})
            (d/"config.yaml").write_text(json.dumps(profile))
            cmd = [self.names[engine], "-d", d, "-f", d/"config.yaml"]
        cpus = self.cpus[offset:offset+self.args.workers]
        async with launch(cmd, self.root, cpus) as proc:
            for attempt in range(30):
                try:
                    await self.one(port)
                    break
                except (ConnectionRefusedError, ConnectionResetError, asyncio.IncompleteReadError):
                    if attempt == 29 or proc.returncode is not None:
                        raise
                    await asyncio.sleep(.1)
            yield port, proc

    async def open(self, port):
        return await connects(port, self.target, CLIENT)

    async def one(self, port, payload=b"test", timeout=5):
        start = now()
        async with asyncio.timeout(timeout):
            rd, wr = await self.open(port)
            try:
                await exchange(rd, wr, payload)
            finally:
                wr.close()
            return now()-start


async def exchange(rd, wr, payload):
    wr.write(payload)
    await wr.drain()
    if await rd.readexactly(len(payload)) != payload:
        raise AssertionError("payload mismatch")


async def drain(lab, timeout=35):
    # A FIN on the local TCP connection can be a write-half close. Keep
    # observing the peer while the proxy is still alive, including AnyTLS.
    start = now()
    while lab.active and now()-start < timeout:
        await asyncio.sleep(.1)
    return round(now()-start, 3)


async def soak(lab):
    args = lab.args
    async with AsyncExitStack() as stack:
        sessions = {}
        for i, name in enumerate(lab.names):
            sessions[name] = await stack.enter_async_context(lab.proxy(name, args.cases[0], i*args.workers))
        start = now()
        counts = {name: Counter() for name in sessions}

        async def worker(name, port, i, persistent):
            payload = os.urandom(4096)
            tally = counts[name]
            rd = wr = None
            try:
                while now()-start < args.seconds:
                    try:
                        async with asyncio.timeout(6):
                            if not wr:
                                rd, wr = await lab.open(port)
                                tally["opened"] += 1
                            await exchange(rd, wr, payload)
                            tally["keep" if persistent else "churn"] += 1
                    except (OSError, ValueError, AssertionError, asyncio.IncompleteReadError) as exc:
                        tally[type(exc).__name__] += 1
                        tally["failed"] += 1
                        if wr:
                            wr.close()
                            wr = None
                    if not persistent and wr:
                        wr.close()
                        wr = None
                    await asyncio.sleep(.25 + i*.001 if persistent else .10 + i*.002)
            finally:
                if wr:
                    wr.close()

        def log(event):
            for name, (_, proc) in sessions.items():
                emit(event, name=name, t=round(now()-start, 2), counts=counts[name],
                     origins=lab.origins, invalid=lab.invalid, **sample(proc))

        log("start")
        async with asyncio.TaskGroup() as tg:
            for name, (port, _) in sessions.items():
                for i in range(36):
                    tg.create_task(worker(name, port, i, i<32))
            while now()-start < args.seconds:
                await asyncio.sleep(max(0, min(15, args.seconds-(now()-start))))
                log("sample")
        await asyncio.sleep(2)
        await drain(lab)
        log("drained")
        assert lab.active == 0
        for c in counts.values():
            assert not c["failed"] and c["churn"] and c["keep"]
            assert c["opened"] == c["churn"] + 32
        assert sum(c["opened"]+1 for c in counts.values()) == lab.origins


def drops():
    rows = Path("/proc/net/netstat").read_text().splitlines()
    for keys, values in zip(rows[::2],rows[1::2]):
        fields = dict(zip(keys.split(), values.split()))
        if "ListenOverflows" in fields:
            return int(fields["ListenOverflows"])
    raise AssertionError("no kernel TCP counters")


async def capacity(lab, port, proc, goal, window, hold):
    semaphore = asyncio.Semaphore(window)
    ready = []
    failures = Counter()
    latencies = []
    connected = []
    echoed = []
    start = now()
    before = sample(proc)
    prior = lab.active
    origins = lab.origins
    lost = drops()

    async def dial(i):
        writer = None
        async with semaphore:
            try:
                head = now()
                async with asyncio.timeout(9):
                    reader, writer = await lab.open(port)
                    opened = now()
                    body = i.to_bytes(4, "big") + os.urandom(lab.args.payload_bytes - 4)
                    await exchange(reader, writer, body)
                done = now()
                connected.append(opened - head)
                echoed.append(done - opened)
                latencies.append(done - head)
                ready.append((reader, writer, body))
            except (OSError, asyncio.IncompleteReadError, ValueError, AssertionError) as exc:
                failures[type(exc).__name__] += 1
                if writer:
                    writer.close()

    async def second(rd, wr, body):
        try:
            async with asyncio.timeout(7):
                await exchange(rd, wr, body[::-1])
            return 1
        except (OSError, asyncio.IncompleteReadError, AssertionError):
            return 0
        finally:
            wr.close()

    await asyncio.gather(*(dial(i) for i in range(goal)))
    elapsed = now()-start
    peak = sample(proc)
    active = lab.active
    await asyncio.sleep(hold)
    two = sum(await asyncio.gather(*(second(*s) for s in ready)))
    await asyncio.sleep(.45)
    immediate = sample(proc)
    grace = await drain(lab)
    return dict(goal=goal, window=window, held=len(ready), active=active, second=two,
                payload_bytes=lab.args.payload_bytes, dial=stats(connected), echo=stats(echoed),
                prior=prior, opened=lab.origins - origins, pending=lab.active,
                after450ms=immediate, settledAfter=round(.45+grace, 3),
                errors=failures, overflows=drops()-lost, duration=round(elapsed, 3), **stats(latencies),
                before=before, loaded=peak, drained=sample(proc))


async def throughput(lab, port, proc, n, mib):
    block = 128 * 1024
    buffered = getattr(getattr(lab, "args", None), "buffered_echo", False)
    if buffered:
        from world_buffered_echo import EchoLane
        opened = await asyncio.gather(*(EchoLane.connect(port, lab.target) for _ in range(n)))
    else:
        opened = await asyncio.gather(*(lab.open(port) for _ in range(n)))
    async def stream(reader, writer):
        data = os.urandom(block)
        try:
            if buffered:
                await reader.echo(data, mib*8//n)
            else:
                for _ in range(mib*8//n):
                    await exchange(reader, writer, data)
        finally:
            writer.close()
    try:
        if buffered:
            await asyncio.gather(*(rd.echo(b"warm", 1) for rd, _ in opened))
        else:
            await asyncio.gather(*(exchange(rd, wr, b"warm") for rd, wr in opened))
        before = sample(proc)
        start = now()
        async with asyncio.timeout(120):
            await asyncio.gather(*(stream(*s) for s in opened))
        elapsed = now()-start
        after = sample(proc)
        return dict(streams=n, mib=mib, seconds=round(elapsed, 5),
                    mbps=round(mib*8*1024**2/elapsed/1e6, 2),
                    cpu_sec=round(after["cpu"]-before["cpu"], 3), rss=after["rss"], hwm=after["hwm"])
    finally:
        for _, wr in opened:
            wr.close()


@asynccontextmanager
async def fresh_target(lab):
    if getattr(lab.args, "splice_echo", False):
        from world_buffered_echo import SpliceEcho
        while True:
            with socket.socket() as listener:
                listener.bind((CLIENT, 0))
                lab.target = listener.getsockname()[1]
                if lab.target in lab.targets:
                    continue
                lab.targets.add(lab.target)
                listener.setblocking(False)
                listener.listen(4096)
                target = SpliceEcho(lab, listener)
                try:
                    yield
                finally:
                    target.close()
                return
    pool = []
    while True:
        if getattr(lab.args, "buffered_echo", False):
            from world_buffered_echo import BufferedEcho
            server = await asyncio.get_running_loop().create_server(
                lambda: BufferedEcho(lab, pool), CLIENT, 0, backlog=4096)
        else:
            server = await asyncio.start_server(lab.echo, CLIENT, 0, backlog=4096)
        lab.target = server.sockets[0].getsockname()[1]
        if lab.target not in lab.targets:
            break
        server.close()
        await server.wait_closed()
    lab.targets.add(lab.target)
    async with server:
        yield


async def load(lab):
    args = lab.args
    complete = True
    for kind in args.cases:
        for rep in range(args.repeat):
            for engine in list(lab.names)[::(-1 if rep%2 else 1)]:
                if args.load_engine and engine != args.load_engine:
                    continue
                # Reusing one destination across all proxy runs exhausts the
                # peer's ephemeral source port range in TIME_WAIT.
                async with fresh_target(lab), lab.load_peer(kind), lab.proxy(engine, kind) as (port, proc):
                    tag = dict(name=engine, kind=kind, rep=rep)
                    if args.mib:
                        # Same payload lengths and both directions. Only one copy is counted as goodput.
                        await throughput(lab, port, proc, 4, 4)
                        latencies = [await lab.one(port, os.urandom(32)) for _ in range(100)]
                        emit("latency", **tag, **stats(latencies))
                        for n in args.streams:
                            emit("throughput", **tag, **await throughput(lab, port, proc, n, args.mib))
                    for goal in args.concurrency:
                        result = await capacity(lab, port, proc, goal, min(goal, args.window), args.hold)
                        emit("capacity", **tag, **result)
                        complete &= result["held"] == result["second"] == result["opened"] == goal
                        complete &= goal <= result["active"] <= goal + result["prior"] and result["pending"] == 0
                        for attempt in range(8):
                            try:
                                await lab.one(port, timeout=2)
                                break
                            except (ValueError, OSError, asyncio.IncompleteReadError, AssertionError):
                                emit("retry", **tag, goal=goal, attempt=attempt)
                                await asyncio.sleep(.3)
                        else:
                            complete = False
                            emit("stuck", **tag, goal=goal)
                            break
                    if args.concurrency:
                        await drain(lab)
                        complete &= not lab.active
                    await asyncio.sleep(.25)
    assert complete, "one or more TCP capacity checks failed"


async def udp_client(goal, window):
    # One connected LAN socket per flow. Keep all sockets alive until a
    # second, different payload has traversed the same mapping. Never retry.
    from world_protocol_interop import ORIGIN
    loop = asyncio.get_running_loop()
    target = (ORIGIN, 25444)
    sockets = []
    limit = asyncio.Semaphore(window)
    initial = {}
    extra = Counter()

    async def echo(sock, size):
        async with limit:
            data = os.urandom(size)
            if size == 128:
                initial[sock] = data
            await loop.sock_sendall(sock, data)
            try:
                async with asyncio.timeout(2):
                    while True:
                        received, origin = await loop.sock_recvfrom(sock, 65535)
                        if origin != target:
                            extra["invalid"] += 1
                            return False
                        if received == data:
                            return True
                        # A duplicate or delayed first echo cannot satisfy the second request.
                        if received != initial[sock]:
                            extra["invalid"] += 1
                            return False
                        extra["previous"] += 1
            except TimeoutError:
                return False

    try:
        for _ in range(goal):
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sockets.append(sock)
            sock.setblocking(False)
            sock.connect(target)
        assert len({s.getsockname() for s in sockets}) == goal
        first = await asyncio.gather(*(echo(s, 128) for s in sockets))
        second = await asyncio.gather(*(echo(s, 800) for s in sockets))
        print(json.dumps(dict(first=sum(first), second=sum(second), previous=extra["previous"],
                              invalid=extra["invalid"],
                              both=sum(a and b for a, b in zip(first, second)))))
    finally:
        for sock in sockets:
            sock.close()


async def udp(lab):
    args = lab.args
    valid = True
    async with transparent_network(args, lab.enter) as lan:
        for kind in args.cases:
            for rep in range(args.repeat):
                for name in list(lab.names)[::(-1 if rep % 2 else 1)]:
                    if args.udp_engine and name != args.udp_engine:
                        continue
                    for goal in args.concurrency:
                        # Do not reuse NAT mappings from the previous core or round.
                        async with lab.peer(), lab.proxy(name, kind) as (_, proc):
                            client = await asyncio.create_subprocess_exec(
                                *lan, sys.executable, "-B", "-c",
                                "from world_runtime_bench import udp_client; import asyncio, sys; "
                                "asyncio.run(udp_client(*map(int, sys.argv[1:])))",
                                str(goal), str(args.window), cwd=Path(__file__).resolve().parent,
                                stdout=asyncio.subprocess.PIPE)
                            try:
                                output, _ = await asyncio.wait_for(
                                    client.communicate(), 10 + 5*math.ceil(goal/args.window))
                                assert client.returncode == 0
                            finally:
                                if client.returncode is None:
                                    client.kill()
                                    await client.wait()
                            result = json.loads(output)
                            valid &= not result["invalid"] and result["both"] > 0
                            emit("udp", name=name, kind=kind, rep=rep, goal=goal, window=args.window,
                                 loaded=sample(proc), **result)
    assert valid, "unexpected UDP echo or no complete flow"


async def probe(lab, port, seconds=1.25):
    try:
        await lab.one(port, os.urandom(32), seconds)
        return True
    except (ValueError, AssertionError, OSError, asyncio.IncompleteReadError):
        return False


async def wait_return(lab, port, start):
    # Parallel, bounded probes keep a single wedged stream from hiding a recovered proxy.
    tasks = set()
    successes = []
    misses = 0
    try:
        for _ in range(110):
            tasks.add(asyncio.create_task(probe(lab, port, 1.5)))
            end = now()+.25
            while tasks and now() < end:
                done, tasks = await asyncio.wait(tasks, timeout=max(0, end-now()),
                                                 return_when=asyncio.FIRST_COMPLETED)
                for task in done:
                    if task.result():
                        successes.append(round((now()-start)*1000, 2))
                    else:
                        misses += 1
            if len(successes) >= 3:
                break
            await asyncio.sleep(max(0, end-now()))
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    return dict(first=successes[0] if successes else None, three=successes[2] if len(successes)>=3 else None,
                missed=misses, recovered=len(successes)>=3)


async def recover(lab):
    def net(*command):
        subprocess.run(command, check=True, timeout=5)

    async def old_test(stream):
        rd, wr = stream
        try:
            async with asyncio.timeout(7):
                await exchange(rd, wr, b"after")
            return True
        except (ValueError, AssertionError, OSError, asyncio.IncompleteReadError):
            return False
        finally:
            wr.close()

    complete = True
    async with AsyncExitStack() as peers:
        await peers.enter_async_context(lab.peer())
        for kind in lab.args.cases:
            for rep in range(lab.args.repeat):
                for mode in lab.args.faults:
                    async with AsyncExitStack() as stack:
                        sessions = {}
                        streams = {}
                        for i, name in enumerate(lab.names):
                            port, proc = await stack.enter_async_context(lab.proxy(name, kind, i*lab.args.workers))
                            sessions[name] = (port, proc)
                            streams[name] = await asyncio.wait_for(lab.open(port), 6)
                            await asyncio.wait_for(exchange(*streams[name], b"before"), 6)
                        if mode in ("loss", "silent"):
                            net("tc", "qdisc", "add", "dev", "wc1", "root", "netem", "loss", "100%")
                            if mode == "silent":
                                net(*lab.enter, "tc", "qdisc", "add", "dev", "ws1", "root", "netem", "loss", "100%")
                                await peers.aclose()
                        elif mode == "link":
                            net("ip", "link", "set", "wc1", "down")
                        else:
                            await peers.aclose()
                        start = now()
                        try:
                            if lab.args.quiet_outage:
                                during = [None] * len(sessions)
                            else:
                                during = await asyncio.gather(*(probe(lab, port) for port, _ in sessions.values()))
                                assert during == [False] * len(sessions), (mode, during)
                            await asyncio.sleep(max(0, lab.args.outage - (now()-start)))
                        finally:
                            if mode in ("loss", "silent"):
                                if mode == "silent":
                                    await peers.enter_async_context(lab.peer())
                                    net(*lab.enter, "tc", "qdisc", "del", "dev", "ws1", "root")
                                net("tc", "qdisc", "del", "dev", "wc1", "root")
                            elif mode == "link":
                                net("ip", "link", "set", "wc1", "up")
                            else:
                                await peers.enter_async_context(lab.peer())
                        restored = now()
                        results = await asyncio.gather(
                            *(wait_return(lab, port, restored) for port, _ in sessions.values()),
                            *(old_test(s) for s in streams.values()))
                        for i, (name, (port, proc)) in enumerate(sessions.items()):
                            assert proc.returncode is None
                            complete &= results[i]["recovered"]
                            emit("recovery", kind=kind, name=name, rep=rep, fault=mode, old=results[i + len(sessions)],
                                 outage=round(restored-start, 2), outage_probe=during[i], **results[i])
    await drain(lab)
    assert complete and not lab.active, "one or more recovery checks failed"


async def run(args, root, enter):
    lab = Lab(args, root, enter)
    if len(lab.cpus) >= 12:
        os.sched_setaffinity(0, lab.cpus[4:8])
    emit("meta", mode=args.mode, seconds=args.seconds, workers=args.workers,
         buffered_echo=args.buffered_echo, cases=args.cases, brutal=args.brutal, mtu=args.mtu,
         **({"splice_echo": True} if getattr(args, "splice_echo", False) else {}),
         peer_initial_size=args.peer_initial_size, load_engine=args.load_engine,
         peer_hash=hashlib.sha256(args.sing_box.read_bytes()).hexdigest(),
         binaries={n: hashlib.sha256(Path(p).read_bytes()).hexdigest() for n,p in lab.names.items()})
    async with fresh_target(lab), AsyncExitStack() as stack:
        if args.mode not in ("recover", "udp", "load"):
            await stack.enter_async_context(lab.peer())
        await globals()[args.mode](lab)
        assert not lab.invalid
        emit("finished", origins=lab.origins, invalid=lab.invalid, active=lab.active)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mihomo", type=lambda p: Path(p).resolve(strict=True),
                        help="optional local interoperability reference")
    for key in ("core", "sing-box"):
        parser.add_argument("--"+key, required=True, type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("--mode", choices=["soak", "load", "recover", "udp"], required=True)
    parser.add_argument("--udp-engine", choices=["world", "mihomo"],
                        help="limit each UDP invocation to one core for clean namespace comparisons")
    parser.add_argument("--nft", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("--cases", nargs="+", default=["hy2"],
                        choices=["ss", "hy2", "trojan", "anytls", "tuic"])
    parser.add_argument("--seconds", type=int, default=1800)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--mtu", type=int, default=1500)
    parser.add_argument("--peer-initial-size", type=int,
                        help="sing-box HY2/TUIC Initial UDP payload in bytes (default uses the peer default)")
    parser.add_argument("--load-engine", choices=["world", "mihomo"],
                        help="run a single engine for load tests, e.g. to isolate a handshake failure")
    parser.add_argument("--streams", nargs="+", type=int, default=[1, 8],
                        help="parallel TCP streams, must divide the total number of 128 KiB blocks")
    parser.add_argument("--brutal", type=int, default=0)
    parser.add_argument("--concurrency", nargs="*", type=int, default=[])
    parser.add_argument("--window", type=int, default=128)
    parser.add_argument("--payload-bytes", type=int, default=32,
                        help="bytes per TCP exchange in capacity tests, 4 through 65536")
    parser.add_argument("--hold", type=float, default=.3)
    parser.add_argument("--buffered-echo", action="store_true",
                        help="Reuse buffers at both ends of the single-process TCP throughput test")
    parser.add_argument("--splice-echo", action="store_true",
                        help="Use a buffered client and Linux splice at the synthetic TCP echo server")
    parser.add_argument("--mib", type=int, default=0)
    parser.add_argument("--faults", nargs="+", choices=["loss", "link", "restart", "silent"],
                        default=["loss", "link", "restart", "silent"])
    parser.add_argument("--quiet-outage", action="store_true", help="send no requests until the link is restored")
    parser.add_argument("--outage", type=int, default=4)
    parser.add_argument("--repeat", type=int, default=1)
    args = parser.parse_args()
    if args.mihomo is None and "mihomo" in (args.udp_engine, args.load_engine):
        parser.error("the selected engine requires --mihomo")
    assert __debug__ and 1 <= args.seconds <= 86400 and 1 <= args.workers <= 16
    assert args.repeat > 0 and args.window > 0 and args.mib >= 0 and args.hold >= 0
    assert all(i > 0 for i in args.concurrency)
    assert 4 <= args.payload_bytes <= 65536
    if args.peer_initial_size is not None and not 1200 <= args.peer_initial_size <= 1452:
        parser.error("peer Initial must be in 1200..1452")
    if args.splice_echo:
        if args.mode != "load" or not args.mib or not hasattr(os, "splice"):
            parser.error("--splice-echo requires Linux splice and load mode with a positive --mib")
        args.buffered_echo = True
    if args.buffered_echo and args.mode != "load":
        parser.error("--buffered-echo requires load mode")
    if args.load_engine and args.mode != "load":
        parser.error("--load-engine requires load mode")
    if not all(n > 0 and (args.mib * 8) % n == 0 for n in args.streams):
        parser.error("--streams must contain positive divisors of 8 * --mib")
    if args.mode == "udp" and (not args.nft or not args.concurrency):
        parser.error("udp requires --nft and --concurrency")
    if args.mode == "load" and not (args.mib or args.concurrency):
        parser.error("load requires --mib or --concurrency")
    if args.mode == "soak" and len(args.cases) != 1:
        parser.error("soak takes a single case")
    with tempfile.TemporaryDirectory(prefix="world-perf-") as tmp, isolated_peer(
            args.mtu, lifetime=max(600, args.seconds+180,
                                   (args.outage+55)*len(args.cases)*len(args.faults)*args.repeat)) as ns:
        asyncio.run(run(args, Path(tmp), ns))
