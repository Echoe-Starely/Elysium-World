"""Optional single-loop echo path for isolating overhead in the Python load generator."""

import asyncio
import os
import socket

from world_core_hy2_smoke import negotiate
from world_protocol_interop import CLIENT, PEER


class BufferedEcho(asyncio.BufferedProtocol):
    """One event loop and at most one outstanding echo per origin connection."""

    def __init__(self, lab, pool):
        self.lab, self.pool = lab, pool
        self.buffer = None

    def connection_made(self, transport):
        self.transport = transport
        self.lab.active += 1
        if transport.get_extra_info("peername")[0] != PEER:
            self.lab.invalid += 1
            transport.close()
            return
        self.lab.origins += 1
        # A deferred write must drain before another read can overwrite it.
        transport.set_write_buffer_limits(high=0, low=0)

    def get_buffer(self, sizehint):
        if self.buffer is None:
            self.buffer = self.pool.pop() if self.pool else memoryview(bytearray(131072))
        return self.buffer

    def release(self):
        if self.buffer is not None and len(self.pool) < 8:
            self.pool.append(self.buffer)
        self.buffer = None

    def buffer_updated(self, size):
        self.transport.write(self.buffer[:size])
        if not self.transport.get_write_buffer_size():
            self.release()

    def pause_writing(self):
        self.transport.pause_reading()

    def resume_writing(self):
        self.release()
        self.transport.resume_reading()

    def connection_lost(self, exc):
        self.lab.active -= 1
        self.release()


class EchoLane(asyncio.BufferedProtocol):
    """Negotiate SOCKS normally, then check a full reply before each next write."""

    def __init__(self):
        self.greeting = asyncio.StreamReader()
        self.data = bytearray(131072)
        self.view = memoryview(self.data)
        self.offset = 0
        self.done = None

    @classmethod
    async def connect(cls, port, target):
        out, lane = await asyncio.get_running_loop().create_connection(cls, "127.0.0.1", port)
        status, _, _ = await negotiate(lane.greeting, out, target, CLIENT)
        if status:
            out.close()
            raise AssertionError(f"SOCKS status {status}")
        return lane, out

    def connection_made(self, transport):
        self.transport = transport

    def connection_lost(self, exc):
        if self.done is not None and not self.done.done():
            self.done.set_exception(exc or EOFError("incomplete echo"))
        self.greeting.feed_eof()

    def get_buffer(self, sizehint):
        return self.view[self.offset:]

    def buffer_updated(self, count):
        if self.done is None:
            self.greeting.feed_data(self.view[:count])
            return
        self.offset += count
        if self.done.done():
            self.transport.abort()
            return
        if self.offset < len(self.payload):
            return
        actual = self.data if self.offset == len(self.data) else self.view[:self.offset]
        if actual != self.payload:
            self.done.set_exception(AssertionError("payload mismatch"))
            self.transport.abort()
            return
        self.remaining -= 1
        self.offset = 0
        if self.remaining:
            self.transport.write(self.payload)
        else:
            self.done.set_result(None)

    async def echo(self, payload, count):
        if self.transport.is_closing():
            raise EOFError("expected a live echo stream")
        assert 0 < len(payload) <= len(self.data) and count > 0
        self.payload = payload
        self.remaining = count
        self.done = asyncio.get_running_loop().create_future()
        self.transport.write(payload)
        await self.done


# Linux benchmark only. Pipes are shared across the event loop, never across
# connections while a write is outstanding. The client still checks all bytes.
def _pipe():
    import fcntl

    pipe = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        fcntl.fcntl(pipe[1], fcntl.F_SETPIPE_SZ, 256 * 1024)
    except OSError:
        # The default pipe may be smaller. Every transfer accepts short I/O.
        pass
    return pipe


def _discard(pipe):
    for fd in pipe:
        os.close(fd)


class _SpliceStream:
    def __init__(self, home, sock):
        self.home = home
        self.sock = sock
        self.fd = sock.fileno()
        self.pipe = None
        self.pending = 0
        home.loop.add_reader(self.fd, self.pump)
        home.live.add(self)
        home.lab.origins += 1
        home.lab.active += 1

    def release(self):
        if self.pipe is not None:
            if self.pending or len(self.home.free) >= 8:
                _discard(self.pipe)
            else:
                self.home.free.append(self.pipe)
            self.pipe = None

    def close(self):
        if self not in self.home.live:
            return
        self.home.loop.remove_reader(self.fd)
        self.home.loop.remove_writer(self.fd)
        self.release()
        self.sock.close()
        self.home.live.remove(self)
        self.home.lab.active -= 1

    def pump(self):
        if self not in self.home.live:
            return
        reading = not self.pending
        loop = self.home.loop
        try:
            if reading:
                self.pipe = self.home.free.pop() if self.home.free else _pipe()
                self.pending = os.splice(self.fd, self.pipe[1], 131072, flags=os.SPLICE_F_NONBLOCK)
                if not self.pending:
                    self.close()
                    return
            while self.pending:
                written = os.splice(self.pipe[0], self.fd, self.pending, flags=os.SPLICE_F_NONBLOCK)
                if not written:
                    raise ConnectionResetError("echo splice made no progress")
                self.pending -= written
        except BlockingIOError:
            if not self.pending:
                self.release()
            elif reading:
                loop.remove_reader(self.fd)
                loop.add_writer(self.fd, self.pump)
            return
        except OSError:
            self.close()
            return
        self.release()
        if not reading:
            loop.remove_writer(self.fd)
            loop.add_reader(self.fd, self.pump)


class SpliceEcho:
    """One temporary listener for a single-process, buffered Linux echo run."""

    def __init__(self, lab, listener):
        self.lab, self.listener = lab, listener
        self.live, self.free = set(), []
        self.loop = asyncio.get_running_loop()
        self.loop.add_reader(listener.fileno(), self.accept)

    def accept(self):
        try:
            sock, address = self.listener.accept()
        except (BlockingIOError, ConnectionAbortedError):
            return
        except OSError:
            self.loop.remove_reader(self.listener.fileno())
            self.lab.invalid += 1
            raise
        if address[0] != PEER:
            self.lab.invalid += 1
            sock.close()
            return
        try:
            sock.setblocking(False)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            _SpliceStream(self, sock)
        except BaseException:
            sock.close()
            raise

    def close(self):
        self.loop.remove_reader(self.listener.fileno())
        for stream in tuple(self.live):
            stream.close()
        for pipe in self.free:
            _discard(pipe)
        self.free.clear()
