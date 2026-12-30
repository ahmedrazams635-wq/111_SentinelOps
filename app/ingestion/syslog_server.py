"""UDP and newline-framed TCP syslog listener.

Syslog has no authentication. A datagram is accepted only if its peer address is listed
on exactly one active source. Bind to a trusted network only; UDP addresses can be spoofed.
Run: python -m app.ingestion.syslog_server
"""
import asyncio
import logging
import time

from sqlalchemy import select

from app.core.config import get_settings
from app.core.logging import setup_logging
from app.db.session import session_factory
from app.ingestion.syslog import SyslogError, parse
from app.models import EventSource
from app.services.ingestion import ingest

log = logging.getLogger("sentinelops")
MAX_LINE = 8192
QUEUE_SIZE = 10_000


def handle(peer: str, lines: list[str]) -> int:
    """Store lines from one peer. Returns the number accepted."""
    with session_factory()() as db:
        sources = [s for s in db.scalars(select(EventSource).where(EventSource.is_active))
                   if peer in s.syslog_ips]
        if len(sources) != 1:
            log.warning("syslog_unauthorized_peer", extra={"count": len(lines)})
            return 0
        items = []
        for line in lines:
            try:
                items.append(parse(line))
            except SyslogError:
                items.append({"metadata": {"raw_line": line[:4096]}})  # recorded as a failure
        return ingest(db, sources[0], items).accepted


async def serve() -> None:
    setup_logging()
    s = get_settings()
    queue: asyncio.Queue = asyncio.Queue(QUEUE_SIZE)

    def offer(peer: str, data: bytes) -> None:
        if len(data) > MAX_LINE:
            log.warning("syslog_oversized_line")
            return
        try:
            queue.put_nowait((peer, data.decode("utf-8", "replace").strip()))
        except asyncio.QueueFull:
            log.warning("syslog_queue_full_dropping")

    class Udp(asyncio.DatagramProtocol):
        def datagram_received(self, data, addr):
            offer(addr[0], data)

    async def tcp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        peer = writer.get_extra_info("peername")[0]
        try:
            while data := await asyncio.wait_for(reader.readline(), timeout=300):
                offer(peer, data)
        except (ValueError, TimeoutError, ConnectionError):
            log.warning("syslog_connection_closed")
        finally:
            writer.close()

    async def consume() -> None:
        while True:
            batch = [await queue.get()]
            deadline = time.monotonic() + 0.5
            while len(batch) < s.max_batch_size and time.monotonic() < deadline:
                try:
                    batch.append(queue.get_nowait())
                except asyncio.QueueEmpty:
                    await asyncio.sleep(0.05)
            by_peer: dict[str, list[str]] = {}
            for peer, line in batch:
                by_peer.setdefault(peer, []).append(line)
            for peer, lines in by_peer.items():
                for attempt in range(3):
                    try:
                        await asyncio.to_thread(handle, peer, lines)
                        break
                    except Exception as exc:
                        log.error("syslog_ingest_failed", extra={"error_type": type(exc).__name__})
                        await asyncio.sleep(2**attempt)

    loop = asyncio.get_running_loop()
    await loop.create_datagram_endpoint(Udp, local_addr=(s.syslog_host, s.syslog_port))
    server = await asyncio.start_server(tcp, s.syslog_host, s.syslog_port, limit=MAX_LINE)
    log.info("syslog_listening")
    async with server:
        await asyncio.gather(server.serve_forever(), consume())


if __name__ == "__main__":
    asyncio.run(serve())
