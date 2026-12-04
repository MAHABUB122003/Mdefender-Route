"""MDefender Route resolver: UDP/TCP DNS + DNS-over-HTTPS in one process."""

from __future__ import annotations

import asyncio
import base64
import hmac
import logging
import socket
import time
from collections import Counter
from contextlib import asynccontextmanager

from dnslib import AAAA, QTYPE, RCODE, RR, A, DNSRecord
from fastapi import FastAPI, Header, Query, Request, Response
from fastapi.responses import JSONResponse

from .config import settings
from .events import EventSink
from .pipeline import ALLOWED, BLOCKED, REWRITTEN, Decision, Pipeline
from .snapshot import SnapshotCache
from .upstream import exchange

logging.basicConfig(level=settings.log_level.upper())
logger = logging.getLogger("mdefender.resolver")


_UDP_PROBE_PACKET = b"\x00\x00MDEF_PING"


class _ProbeClient(asyncio.DatagramProtocol):
    def __init__(self, future: asyncio.Future[bytes]) -> None:
        self.future = future

    def datagram_received(self, data: bytes, addr) -> None:  # noqa: ANN001
        if not self.future.done():
            self.future.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self.future.done():
            self.future.set_exception(exc)


def _normalise_qtype(value: str) -> str:
    return value.upper()


class DnsAnswerCache:
    """Bounded in-memory TTL cache for upstream NOERROR/NXDOMAIN DNS replies."""

    def __init__(self, *, min_ttl: int = 30, max_ttl: int = 300, max_entries: int = 20_000) -> None:
        self.min_ttl = max(1, min_ttl)
        self.max_ttl = max(self.min_ttl, max_ttl)
        self.max_entries = max(100, max_entries)
        self._store: dict[tuple[str, str], tuple[float, bytes]] = {}
        self.hits = 0
        self.misses = 0

    def _prune(self, now: float) -> None:
        if len(self._store) < self.max_entries:
            return
        expired = [k for k, (exp, _) in self._store.items() if exp <= now]
        for k in expired:
            self._store.pop(k, None)
        if len(self._store) >= self.max_entries:
            drop_n = max(1, len(self._store) // 5)
            for k in list(self._store.keys())[:drop_n]:
                self._store.pop(k, None)

    def get(self, key: tuple[str, str], request: DNSRecord, *, rewrite_rname: bool = False) -> bytes | None:
        now = time.monotonic()
        entry = self._store.get(key)
        if not entry:
            self.misses += 1
            return None
        expires_at, raw_reply = entry
        if expires_at <= now:
            self._store.pop(key, None)
            self.misses += 1
            return None

        try:
            reply = DNSRecord.parse(raw_reply)
        except Exception:
            self._store.pop(key, None)
            self.misses += 1
            return None

        ttl_left = max(1, int(expires_at - now))
        reply.header.id = request.header.id
        reply.questions = [request.q]
        for resource in reply.rr:
            resource.ttl = min(resource.ttl, ttl_left) if resource.ttl else ttl_left
            if rewrite_rname:
                resource.rname = request.q.qname
        self.hits += 1
        return bytes(reply.pack())

    def put(self, key: tuple[str, str], raw_reply: bytes) -> None:
        try:
            parsed = DNSRecord.parse(raw_reply)
        except Exception:
            return
        if parsed.header.tc:
            return
        rcode = parsed.header.rcode
        if rcode not in (RCODE.NOERROR, RCODE.NXDOMAIN):
            return

        if rcode == RCODE.NOERROR and parsed.rr:
            raw_ttl = min((int(rr.ttl) for rr in parsed.rr if rr.ttl is not None), default=self.min_ttl)
            ttl = max(self.min_ttl, min(self.max_ttl, raw_ttl))
        else:
            ttl = self.min_ttl

        now = time.monotonic()
        self._prune(now)
        self._store[key] = (now + ttl, raw_reply)

    @property
    def size(self) -> int:
        return len(self._store)


class Engine:
    def __init__(self) -> None:
        self.pipeline = Pipeline(
            ml_model_path=settings.ml_model or None,
            ml_threshold=settings.ml_threshold,
            bloom_path=settings.bloom_path or None,
        )
        self.cache = SnapshotCache(
            base_url=settings.backend_url,
            secret=settings.resolver_secret,
            ttl=settings.snapshot_ttl,
        )
        self.answer_cache = DnsAnswerCache(
            min_ttl=settings.answer_cache_min_ttl,
            max_ttl=settings.answer_cache_max_ttl,
            max_entries=settings.answer_cache_size,
        )
        self.sink = EventSink(
            base_url=settings.backend_url,
            secret=settings.resolver_secret,
            flush_seconds=settings.event_flush_seconds,
            batch_size=settings.event_batch_size,
        )
        self.started_at = time.time()
        self.queries = 0
        self._allowed_seen = 0
        self.actions: Counter[str] = Counter()
        self.rate: dict[str, tuple[float, int]] = {}
        self._transport: asyncio.DatagramTransport | None = None
        self._udp_transports: list[asyncio.DatagramTransport] = []
        self._udp_bindings: dict[str, asyncio.DatagramTransport] = {}
        self._udp_fallback_mode = False
        self._udp_watch_task: asyncio.Task[None] | None = None
        self._tcp_server: asyncio.Server | None = None

    def _detect_fallback_udp_hosts(self) -> list[str]:
        """Return active LAN IP and loopback for Windows ICS wildcard-bind fallback."""
        hosts: list[str] = []
        sock: socket.socket | None = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.connect((settings.upstream, settings.upstream_port))
            lan_ip = sock.getsockname()[0]
            if lan_ip and lan_ip != "0.0.0.0":
                hosts.append(lan_ip)
        except OSError:
            pass
        finally:
            if sock is not None:
                sock.close()
        if "127.0.0.1" not in hosts:
            hosts.append("127.0.0.1")
        return hosts

    async def _probe_udp_host(self, loop: asyncio.AbstractEventLoop, host: str) -> bool:
        """Verify an interface-bound UDP 53 socket still receives datagrams."""
        future: asyncio.Future[bytes] = loop.create_future()
        transport: asyncio.DatagramTransport | None = None
        try:
            transport, _ = await loop.create_datagram_endpoint(
                lambda: _ProbeClient(future),
                remote_addr=(host, settings.udp_port),
            )
            transport.sendto(_UDP_PROBE_PACKET)
            reply = await asyncio.wait_for(future, timeout=0.45)
            return reply == b"MDEF_OK"
        except Exception:
            return False
        finally:
            if transport is not None:
                transport.close()

    async def _bind_udp_host(self, loop: asyncio.AbstractEventLoop, host: str, reason: str) -> bool:
        old = self._udp_bindings.pop(host, None)
        if old is not None:
            if old in self._udp_transports:
                self._udp_transports.remove(old)
            old.close()
        try:
            transport, _ = await loop.create_datagram_endpoint(
                lambda: _UDPProtocol(self),
                local_addr=(host, settings.udp_port),
            )
            self._udp_bindings[host] = transport
            self._udp_transports.append(transport)
            if self._transport is None or self._transport.is_closing():
                self._transport = transport
            logger.info("UDP DNS resolver bound on %s:%s (%s)", host, settings.udp_port, reason)
            return True
        except Exception as host_exc:
            logger.debug("Fallback UDP bind failed on %s:%s (%s)", host, settings.udp_port, host_exc)
            return False

    async def _watch_udp_interfaces(self) -> None:
        """Auto-rebind interface UDP sockets if Ethernet disconnects/router reboots."""
        loop = asyncio.get_running_loop()
        while True:
            await asyncio.sleep(5.0)
            desired = self._detect_fallback_udp_hosts()
            for host in list(self._udp_bindings):
                if host not in desired:
                    stale = self._udp_bindings.pop(host)
                    if stale in self._udp_transports:
                        self._udp_transports.remove(stale)
                    stale.close()
            for host in desired:
                existing = self._udp_bindings.get(host)
                healthy = (
                    existing is not None
                    and not existing.is_closing()
                    and await self._probe_udp_host(loop, host)
                )
                if not healthy:
                    await self._bind_udp_host(loop, host, "interface recovery")

    # ------------------------------------------------------------------ lifecycle
    async def start(self) -> None:
        await self.sink.start()
        loop = asyncio.get_running_loop()
        try:
            transport, _ = await loop.create_datagram_endpoint(
                lambda: _UDPProtocol(self),
                local_addr=(settings.udp_host, settings.udp_port),
            )
            self._transport = transport
            self._udp_transports.append(transport)
            logger.info("UDP DNS resolver bound on %s:%s", settings.udp_host, settings.udp_port)
        except Exception as exc:
            if settings.udp_host == "0.0.0.0":
                self._udp_fallback_mode = True
                for host in self._detect_fallback_udp_hosts():
                    await self._bind_udp_host(loop, host, "interface fallback")
                self._udp_watch_task = asyncio.create_task(self._watch_udp_interfaces())
            if not self._udp_transports:
                logger.warning(
                    "Could not bind UDP socket on %s:%s (%s). In development without root/admin, DoH on port %s is available.",
                    settings.udp_host,
                    settings.udp_port,
                    exc,
                    settings.doh_port,
                )
        try:
            self._tcp_server = await asyncio.start_server(
                self._handle_tcp,
                settings.udp_host,
                settings.udp_port,
            )
            logger.info("TCP DNS resolver bound on %s:%s", settings.udp_host, settings.udp_port)
        except Exception as exc:
            logger.warning("Could not bind TCP socket on %s:%s (%s)", settings.udp_host, settings.udp_port, exc)
        logger.info(
            "DoH resolver on %s:%s · upstream %s",
            settings.doh_host,
            settings.doh_port,
            settings.upstream,
        )

    async def _handle_tcp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        client_ip = "unknown"
        peer = writer.get_extra_info("peername")
        if peer:
            client_ip = str(peer[0])
        try:
            while not reader.at_eof():
                try:
                    length_bytes = await asyncio.wait_for(reader.readexactly(2), timeout=5.0)
                except (asyncio.IncompleteReadError, asyncio.TimeoutError):
                    break
                length = int.from_bytes(length_bytes, "big")
                if length == 0 or length > 65535:
                    break
                data = await asyncio.wait_for(reader.readexactly(length), timeout=5.0)
                reply = await self.resolve(data, client_ip)
                if reply:
                    writer.write(len(reply).to_bytes(2, "big") + reply)
                    await writer.drain()
        except (ConnectionResetError, BrokenPipeError):
            pass
        except Exception:
            logger.exception("TCP DNS query handling error")
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def stop(self) -> None:
        if self._udp_watch_task is not None:
            self._udp_watch_task.cancel()
            try:
                await self._udp_watch_task
            except asyncio.CancelledError:
                pass
            self._udp_watch_task = None
        for transport in self._udp_transports:
            transport.close()
        self._udp_transports.clear()
        self._udp_bindings.clear()
        self._transport = None
        if self._tcp_server:
            self._tcp_server.close()
            await self._tcp_server.wait_closed()
            self._tcp_server = None
        await self.sink.stop()
        await self.cache.close()

    # ------------------------------------------------------------------ rate limit
    def _allow(self, client_ip: str) -> bool:
        now = time.monotonic()
        if len(self.rate) > 50_000:
            expired = [k for k, (w, _) in self.rate.items() if now - w > 5.0]
            for k in expired:
                del self.rate[k]
        window, count = self.rate.get(client_ip, (now, 0))
        if now - window > 1.0:
            self.rate[client_ip] = (now, 1)
            return True
        if count > settings.rate_limit:
            return False
        self.rate[client_ip] = (window, count + 1)
        return True

    # ------------------------------------------------------------------ responses
    @staticmethod
    def _blocked(request: DNSRecord, qtype: str) -> bytes:
        reply = request.reply()
        if qtype in ("A", "ANY"):
            reply.add_answer(RR(request.q.qname, QTYPE.A, rdata=A("0.0.0.0"), ttl=60))
        elif qtype == "AAAA":
            reply.add_answer(RR(request.q.qname, QTYPE.AAAA, rdata=AAAA("::"), ttl=60))
        return reply.pack()

    @staticmethod
    def _servfail(request: DNSRecord) -> bytes:
        reply = request.reply()
        reply.header.rcode = RCODE.SERVFAIL
        return reply.pack()

    @staticmethod
    def _refused(request: DNSRecord) -> bytes:
        reply = request.reply()
        reply.header.rcode = RCODE.REFUSED
        return reply.pack()

    async def _forward(self, request: DNSRecord, raw: bytes, qname: str, qtype: str) -> bytes:
        cache_key = (qname, qtype)
        if settings.answer_cache_size > 0:
            cached = self.answer_cache.get(cache_key, request)
            if cached is not None:
                return cached

        answer = await exchange(
            raw,
            host=settings.upstream,
            port=settings.upstream_port,
            timeout=settings.upstream_timeout,
        )
        if answer:
            if settings.answer_cache_size > 0:
                self.answer_cache.put(cache_key, answer)
            return answer
        return self._servfail(request)

    async def _rewrite(self, request: DNSRecord, target: str, qtype: str) -> bytes:
        cache_key = (f"rewrite:{target}", qtype)
        if settings.answer_cache_size > 0:
            cached = self.answer_cache.get(cache_key, request, rewrite_rname=True)
            if cached is not None:
                return cached

        query = DNSRecord.question(target, qtype)
        answer = await exchange(
            query.pack(),
            host=settings.upstream,
            port=settings.upstream_port,
            timeout=settings.upstream_timeout,
        )
        if not answer:
            return self._servfail(request)

        if settings.answer_cache_size > 0:
            self.answer_cache.put(cache_key, answer)

        reply = DNSRecord.parse(answer)
        reply.header.id = request.header.id
        reply.questions = [request.q]
        for resource in reply.rr:
            resource.rname = request.q.qname
        return reply.pack()

    # ------------------------------------------------------------------ resolve
    async def resolve(
        self, data: bytes, client_ip: str, network_key: str | None = None
    ) -> bytes | None:
        try:
            request = DNSRecord.parse(data)
        except Exception:  # noqa: BLE001 - malformed packets are dropped
            return None

        if not self._allow(client_ip):
            return self._servfail(request)

        qname = str(request.q.qname).rstrip(".").lower()
        qtype = _normalise_qtype(QTYPE[request.q.qtype] or "A")
        explicit_default = (
            settings.default_network_key
            if settings.default_network_key not in ("", "default")
            else None
        )
        key = network_key or explicit_default or "default"

        self.queries += 1

        # Canary: proves the router is really using this network key.
        if qname.startswith("verify."):
            decision = Decision(
                action=BLOCKED,
                layer="L0_CANARY",
                reason="Verification canary",
                category="canary",
                latency_ms=0.1,
            )
            reply = self._blocked(request, qtype)
        elif qname == "use-application-dns.net":
            # Browser DoH Canary: signals Chrome & Firefox that parental controls are active
            reply = request.reply()
            reply.header.rcode = RCODE.NXDOMAIN
            return reply.pack()
        else:
            if network_key is not None:
                snapshot = await self.cache.get(network_key)
                if snapshot is None:
                    if settings.require_network_key or network_key not in ("default", "local"):
                        return self._refused(request)
                    snapshot = await self.cache.get("default")
            elif explicit_default is not None:
                snapshot = await self.cache.get(explicit_default)
            else:
                snapshot = await self.cache.get_by_ip(client_ip)
                if snapshot is not None:
                    key = snapshot.key
                elif settings.require_linked_ip:
                    return self._refused(request)
                else:
                    snapshot = await self.cache.get("default")

            if snapshot is None:
                return self._refused(request)

            decision = self.pipeline.evaluate(qname, snapshot, client_ip=client_ip)
            if decision.action == BLOCKED:
                reply = self._blocked(request, qtype)
            elif decision.action == REWRITTEN and decision.rewrite:
                reply = await self._rewrite(request, decision.rewrite, qtype)
            else:
                reply = await self._forward(request, data, qname, qtype)

        self.actions[decision.action] += 1
        should_log = True
        if decision.action == ALLOWED:
            self._allowed_seen += 1
            every = settings.allowed_log_every
            should_log = every == 1 or (every > 1 and self._allowed_seen % every == 0)

        if settings.events_enabled and should_log:
            await self.sink.add(
                key,
                {
                    "domain": qname,
                    "action": decision.action,
                    "category": decision.category,
                    "layer": decision.layer,
                    "reason": decision.reason,
                    "latency_ms": decision.latency_ms,
                    "device_ip": client_ip,
                    "qtype": qtype,
                },
            )
        return reply


class _UDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, engine: Engine) -> None:
        self.engine = engine
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:  # type: ignore[override]
        self.transport = transport  # type: ignore[assignment]
        try:
            sock = transport.get_extra_info("socket")
            if sock and hasattr(socket, "SIO_UDP_CONNRESET"):
                sock.ioctl(socket.SIO_UDP_CONNRESET, False)
        except Exception:
            pass

    def datagram_received(self, data: bytes, addr) -> None:  # noqa: ANN001 - asyncio
        if (
            data == _UDP_PROBE_PACKET
            and self.transport
            and not self.transport.is_closing()
            and (addr[0] == "127.0.0.1" or addr[0] in self.engine._udp_bindings)
        ):
            self.transport.sendto(b"MDEF_OK", addr)
            return
        asyncio.create_task(self._respond(data, addr))

    def error_received(self, exc: Exception) -> None:
        pass

    def connection_lost(self, exc: Exception | None) -> None:
        pass

    async def _respond(self, data: bytes, addr) -> None:  # noqa: ANN001
        try:
            reply = await self.engine.resolve(data, addr[0])
        except Exception:  # noqa: BLE001 - one bad query must not kill the listener
            logger.exception("query failed")
            return
        if reply and self.transport and not self.transport.is_closing():
            try:
                self.transport.sendto(reply, addr)
            except Exception:
                pass


engine = Engine()


@asynccontextmanager
async def lifespan(_: FastAPI):
    await engine.start()
    yield
    await engine.stop()


app = FastAPI(title="MDefender Route resolver", version="0.1.0", lifespan=lifespan)

MAX_DNS_PACKET_BYTES = 4096


@app.middleware("http")
async def security_headers(request: Request, call_next):  # noqa: ANN001, ANN201
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Cache-Control", "no-store")
    return response


@app.get("/health", tags=["system"])
async def health() -> dict:
    return {
        "status": "ok",
        "uptime_seconds": round(time.time() - engine.started_at, 1),
        "queries": engine.queries,
        "actions": dict(engine.actions),
        "snapshot_cache": engine.cache.size,
        "answer_cache": {
            "entries": engine.answer_cache.size,
            "hits": engine.answer_cache.hits,
            "misses": engine.answer_cache.misses,
        },
        "snapshot_fetch_errors": engine.cache.fetch_errors,
        "ml_enabled": engine.pipeline.ml_enabled,
        "signatures": engine.pipeline.signature_count,
        "upstream": f"{settings.upstream}:{settings.upstream_port}",
        "network_key_configured": bool(settings.default_network_key),
        "events": {
            "delivered": engine.sink.delivered,
            "failed": engine.sink.failed,
            "pending": engine.sink.pending,
        },
    }


def _decode(value: str) -> bytes | None:
    if len(value) > 6000:
        return None
    try:
        padding = "=" * (-len(value) % 4)
        decoded = base64.urlsafe_b64decode(value + padding)
        if len(decoded) > MAX_DNS_PACKET_BYTES:
            return None
        return decoded
    except Exception:
        return None


@app.post("/inspect", include_in_schema=False)
async def inspect(
    payload: dict, x_resolver_secret: str | None = Header(default=None)
) -> JSONResponse:
    """Evaluate a domain against a network's policy without resolving it."""
    if not x_resolver_secret or not hmac.compare_digest(
        x_resolver_secret, settings.resolver_secret
    ):
        return JSONResponse(status_code=401, content={"error": "unauthorised"})

    network_key = (payload.get("network_key") or "").strip()
    domain = (payload.get("domain") or "").strip().lower().rstrip(".")
    if not network_key or not domain:
        return JSONResponse(status_code=400, content={"error": "bad_request"})

    snapshot = await engine.cache.get(network_key)
    if not snapshot:
        return JSONResponse(status_code=404, content={"error": "no_snapshot"})

    decision = engine.pipeline.evaluate(domain, snapshot)
    return JSONResponse(
        content={
            "domain": domain,
            "action": decision.action,
            "layer": decision.layer,
            "reason": decision.reason,
            "category": decision.category,
            "latency_ms": decision.latency_ms,
            "rewritten_domain": decision.rewrite,
        }
    )


@app.get("/dns-query", include_in_schema=False)
async def doh_get_default(
    request: Request,
    dns: str = Query(..., description="base64url encoded DNS message"),
) -> Response:
    if settings.require_network_key:
        return JSONResponse(status_code=401, content={"error": "network_key_required"})
    return await doh_get(settings.default_network_key or "default", request, dns)


@app.post("/dns-query", include_in_schema=False)
async def doh_post_default(request: Request) -> Response:
    if settings.require_network_key:
        return JSONResponse(status_code=401, content={"error": "network_key_required"})
    return await doh_post(settings.default_network_key or "default", request)


@app.get("/dns-query/{network_key}", include_in_schema=False)
async def doh_get(
    network_key: str,
    request: Request,
    dns: str = Query(..., description="base64url encoded DNS message"),
) -> Response:
    if settings.require_network_key and network_key in ("default", "local"):
        return JSONResponse(status_code=401, content={"error": "network_key_required"})
    data = _decode(dns)
    if not data:
        return Response(status_code=400)
    reply = await engine.resolve(data, request.client.host if request.client else "unknown", network_key)
    if not reply:
        return Response(status_code=400)
    return Response(content=bytes(reply), media_type="application/dns-message")


@app.post("/dns-query/{network_key}", include_in_schema=False)
async def doh_post(network_key: str, request: Request) -> Response:
    if settings.require_network_key and network_key in ("default", "local"):
        return JSONResponse(status_code=401, content={"error": "network_key_required"})
    data = await request.body()
    if not data or len(data) > MAX_DNS_PACKET_BYTES:
        return Response(status_code=413 if len(data) > MAX_DNS_PACKET_BYTES else 400)
    reply = await engine.resolve(data, request.client.host if request.client else "unknown", network_key)
    if not reply:
        return Response(status_code=400)
    return Response(content=bytes(reply), media_type="application/dns-message")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "app.server:app",
        host=settings.doh_host,
        port=settings.doh_port,
        log_level=settings.log_level,
    )
