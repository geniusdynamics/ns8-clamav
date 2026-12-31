"""Private ClamAV scan service. Application and daemon replies are bounded."""

import asyncio
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import socket
import ssl
import struct
import tempfile
import time

MAX_BYTES = 10 * 1024 * 1024
MAX_CONSUMERS = 128
MAX_CONNECTIONS = 32
MAX_SCANS = 4
SCAN_TIMEOUT = 2.3
PROBE_PERIOD = 5
PROBE_VALIDITY = 12
CHUNK_BYTES = 65536
SCAN_PATH = "/v1/scan"
PROBE_MESSAGE = b"Subject: scanner health probe\r\n\r\nPlain text health probe.\r\n"
TOKEN = re.compile(rb"(?i:Bearer) ([A-Za-z0-9_-]{42}[AEIMQUYcgkosw048])")
HEADER = re.compile(rb"([A-Za-z0-9!#$%&'*+.^_`|~-]+):[ \t]*([\t\x20-\x7e]*)")
VERSION = re.compile(rb"ClamAV ([\d.]+)/(\d+)/(.*)")
# Exact cl_strerror messages in ClamAV 1.5.5. Infrastructure and unknown
# errors must stay retryable so the consumer can use an equivalent standby.
INCOMPLETE_REPLIES = {
    b"stream: Exceeded time limit ERROR",
    b"stream: Exceeded max recursion depth ERROR",
    b"stream: Exceeded max scan size ERROR",
    b"stream: Exceeded max scan files ERROR",
    b"stream: Bad format or broken data ERROR",
    b"stream: Can't unpack some data ERROR",
    b"stream: Can't parse data ERROR",
}
REASONS = {
    400: "invalid_request", 401: "unauthorized", 404: "not_found",
    405: "method_not_allowed", 408: "request_timeout", 413: "too_large",
    415: "unsupported_media", 422: "incomplete", 429: "busy", 503: "unavailable",
}


def read_json(path, default):
    try:
        with path.open(encoding="utf-8") as stream:
            return json.load(stream)
    except FileNotFoundError:
        return default


def atomic_write(path, contents):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(contents)
            stream.flush()
            os.fsync(stream.fileno())
            temporary.replace(path)
            directory = os.open(path.parent, os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            temporary.unlink(missing_ok=True)


def write_json(path, value):
    atomic_write(path, json.dumps(value, separators=(",", ":")).encode())


def authorized(header, grants):
    match = TOKEN.fullmatch(header)
    if match is None:
        return False
    digest = hashlib.sha256(match[1]).hexdigest()
    accepted = False
    for grant in grants.values():
        accepted |= hmac.compare_digest(digest, grant["verifier"])
    return accepted


class RequestError(Exception):
    def __init__(self, status):
        self.status = status


class ClamdProtocolError(Exception):
    """The daemon closed or exceeded its bounded reply without a verdict."""


def verdict(reply):
    if reply == b"stream: OK":
        return "clean"
    found = re.fullmatch(rb"stream: ([!-~]{1,900}) FOUND", reply)
    if found:
        if found[1].startswith((
            b"Heuristics.Limits.", b"Heuristics.Encrypted", b"Heuristics.Broken.",
        )):
            raise RequestError(422)
        return "infected"
    if reply == b"INSTREAM size limit exceeded. ERROR":
        raise RequestError(413)
    if reply in INCOMPLETE_REPLIES:
        raise RequestError(422)
    raise RequestError(503)


def parse_version(reply):
    match = VERSION.fullmatch(reply)
    if match is None:
        raise ValueError("No loaded daily definitions")
    # clamd's VERSION command uses ctime in the daemon's timezone (UTC).
    import datetime

    stamp = datetime.datetime.strptime(match[3].decode("ascii"), "%a %b %d %H:%M:%S %Y")
    stamp = stamp.replace(tzinfo=datetime.timezone.utc).timestamp()
    if stamp > time.time() + 300 or int(match[2]) < 1:
        raise ValueError("Invalid daily definition date or version")
    return {"engine_version": match[1].decode(), "database_version": int(match[2]), "database_timestamp": int(stamp)}


class Clamd:
    def __init__(self, path):
        self.path = path

    async def command(self, name, body=None):
        reader, writer = await asyncio.open_unix_connection(self.path, limit=1024)
        try:
            writer.write(b"z" + name + b"\0")
            if body is not None:
                async for chunk in body:
                    writer.write(struct.pack(">I", len(chunk)) + chunk)
                    await writer.drain()
                writer.write(b"\0" * 4)
            await writer.drain()
            try:
                reply = await reader.readuntil(b"\0")
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError) as error:
                raise ClamdProtocolError() from error
            if await reader.read(1):
                raise RequestError(503)
            return reply[:-1]
        finally:
            writer.close()

    async def scan(self, body):
        return verdict(await self.command(b"INSTREAM", body))

    async def probe(self):
        async def sample():
            yield PROBE_MESSAGE

        loaded = parse_version(await self.command(b"VERSION"))
        if await self.scan(sample()) != "clean":
            raise RequestError(503)
        return loaded


async def headers(reader):
    raw = await reader.readuntil(b"\r\n\r\n")
    request, *lines = raw[:-4].split(b"\r\n")
    parts = request.split(b" ")
    if len(parts) != 3 or parts[2] not in (b"HTTP/1.1", b"HTTP/1.0"):
        raise RequestError(400)
    method, path, _ = parts
    if path != SCAN_PATH.encode():
        raise RequestError(404)
    if method != b"POST":
        raise RequestError(405)
    result = {}
    for line in lines:
        match = HEADER.fullmatch(line)
        if match is None or match[1].lower() in result:
            raise RequestError(400)
        result[match[1].lower()] = match[2].strip()
    return result


def framing(fields, max_bytes):
    if fields.get(b"content-type", b"").lower() != b"application/octet-stream":
        raise RequestError(415)
    if fields.get(b"content-encoding", b"identity").lower() != b"identity":
        raise RequestError(415)
    transfer = fields.get(b"transfer-encoding")
    length = fields.get(b"content-length")
    if transfer is not None:
        if length is not None or transfer.lower() != b"chunked":
            raise RequestError(400)
        return None
    if length is None or re.fullmatch(rb"[0-9]{1,15}", length) is None:
        raise RequestError(400)
    length = int(length)
    if length > max_bytes:
        raise RequestError(413)
    if length == 0:
        raise RequestError(422)
    return length


async def body_chunks(reader, length, max_bytes):
    if length is not None:
        while length:
            chunk = await reader.readexactly(min(length, CHUNK_BYTES))
            length -= len(chunk)
            yield chunk
        return

    total = 0
    while True:
        line = await reader.readuntil(b"\r\n")
        if re.fullmatch(rb"[0-9a-fA-F]{1,12}\r\n", line) is None:
            raise RequestError(400)
        size = int(line[:-2], 16)
        if total + size > max_bytes:
            raise RequestError(413)
        if size == 0:
            # V1 has no trailers; a chunked body must have a complete terminator.
            if await reader.readexactly(2) != b"\r\n":
                raise RequestError(400)
            if total == 0:
                raise RequestError(422)
            return
        total += size
        while size:
            chunk = await reader.readexactly(min(size, CHUNK_BYTES))
            size -= len(chunk)
            yield chunk
        if await reader.readexactly(2) != b"\r\n":
            raise RequestError(400)


async def send_response(writer, status, outcome):
    body = json.dumps({"verdict" if status == 200 else "error": outcome}).encode()
    extra = "Allow: POST\r\n" if status == 405 else ""
    if status == 401:
        extra = 'WWW-Authenticate: Bearer realm="clamav"\r\n'
    writer.write((
        f"HTTP/1.1 {status} {'OK' if status == 200 else 'Error'}\r\n"
        f"{extra}Content-Type: application/json\r\n"
        f"Connection: close\r\nCache-Control: no-store\r\nContent-Length: {len(body)}\r\n\r\n"
    ).encode() + body)
    await writer.drain()


def tls_context(bundle):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(bundle)
    return context


class Gateway:
    def __init__(self, directory, policy):
        self.directory = directory
        self.policy = policy
        self.clamd = Clamd(directory / "socket" / "clamd.sock")
        self.connections = set()
        self.active_scans = 0
        self.health = {}
        self.checked_at = 0.0
        self.counts = {}
        self.scan_seconds = 0.0
        self.scan_count = 0
        self.stopping = False

    def readiness(self):
        stamp = self.health.get("database_timestamp")
        age = max(0, int(time.time()) - stamp) if stamp else None
        valid = self.checked_at > 0 and time.monotonic() - self.checked_at < PROBE_VALIDITY
        ready = valid and age is not None and age < self.policy["hard_hours"] * 3600
        return {
            **self.health, "ready": ready, "signature_age_seconds": age,
            "stale": age is not None and age >= self.policy["warning_hours"] * 3600,
        }

    async def health_loop(self):
        while True:
            try:
                self.health = await asyncio.wait_for(self.clamd.probe(), 2.0)
                self.checked_at = time.monotonic()
            except (OSError, asyncio.TimeoutError, ClamdProtocolError, RequestError, ValueError):
                self.health = {**self.health, "probe_error": "probe_failed"}
                self.checked_at = 0.0
            update = read_json(self.directory / "freshclam-status.json", {})
            write_json(self.directory / "scanner-health.json", {
                **self.readiness(), "observed_at": int(time.time()), "update": update,
                "counts": self.counts, "scan_seconds": self.scan_seconds, "scan_count": self.scan_count,
            })
            await asyncio.sleep(PROBE_PERIOD)

    async def request(self, reader, writer):
        fields = await headers(reader)
        grants = read_json(self.directory / "grants.json", {})
        if not authorized(fields.get(b"authorization", b""), grants):
            raise RequestError(401)
        max_bytes = self.policy["max_bytes"]
        length = framing(fields, max_bytes)
        if self.stopping or not self.readiness()["ready"]:
            raise RequestError(503)
        if self.active_scans >= MAX_SCANS:
            raise RequestError(429)
        self.active_scans += 1
        started = time.monotonic()
        try:
            expect = fields.get(b"expect", b"").lower()
            if expect:
                if expect != b"100-continue":
                    raise RequestError(400)
                writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
                await writer.drain()
            outcome = await self.clamd.scan(body_chunks(reader, length, max_bytes))
            if not self.readiness()["ready"]:
                raise RequestError(503)
            # A revocation that happened during a scan must not return a verdict
            # under the removed credential.
            if not authorized(fields[b"authorization"], read_json(self.directory / "grants.json", {})):
                raise RequestError(401)
            return outcome
        finally:
            self.active_scans -= 1
            self.scan_seconds += time.monotonic() - started
            self.scan_count += 1

    async def client(self, connection, tls):
        loop = asyncio.get_running_loop()
        reader = asyncio.StreamReader(limit=8192)
        protocol = asyncio.StreamReaderProtocol(reader)
        writer = None
        try:
            transport, _ = await loop.connect_accepted_socket(
                lambda: protocol, connection, ssl=tls, ssl_handshake_timeout=1.5,
            )
            writer = asyncio.StreamWriter(transport, protocol, reader, loop)
            status = 200
            try:
                outcome = await asyncio.wait_for(self.request(reader, writer), SCAN_TIMEOUT)
            except RequestError as error:
                status = error.status
            except asyncio.LimitOverrunError:
                status = 400
            except asyncio.IncompleteReadError:
                status = 422
            except asyncio.TimeoutError:
                status = 503
            except (OSError, ValueError, KeyError, TypeError, ClamdProtocolError):
                status = 503
            if status != 200:
                outcome = REASONS[status]
            self.counts[outcome] = self.counts.get(outcome, 0) + 1
            await asyncio.wait_for(send_response(writer, status, outcome), 0.3)
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            if writer is None:
                connection.close()
            else:
                # Abort after a short orderly close: never let a peer hold a
                # slot by withholding its TLS shutdown response.
                writer.close()
                try:
                    await asyncio.wait_for(writer.wait_closed(), 0.2)
                except (OSError, asyncio.TimeoutError):
                    writer.transport.abort()

    async def serve(self):
        loop = asyncio.get_running_loop()
        stopped = asyncio.Event()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, stopped.set)
        tls = tls_context(self.directory / "tls" / (self.policy["certificate"] + ".pem"))
        mesh = ipaddress.ip_network(self.policy["network"])
        with socket.create_server((self.policy["host"], self.policy["port"]), backlog=32) as listening:
            listening.setblocking(False)
            async def accept():
                while True:
                    client, peer = await loop.sock_accept(listening)
                    if ipaddress.ip_address(peer[0]) not in mesh:
                        client.close()
                        continue
                    if len(self.connections) >= MAX_CONNECTIONS:
                        client.close()
                        self.counts["busy"] = self.counts.get("busy", 0) + 1
                        continue
                    task = asyncio.create_task(self.client(client, tls))
                    self.connections.add(task)
                    task.add_done_callback(self.connections.discard)

            health = asyncio.create_task(self.health_loop())
            accepting = asyncio.create_task(accept())
            stop = asyncio.create_task(stopped.wait())
            try:
                done, _ = await asyncio.wait((health, accepting, stop), return_when=asyncio.FIRST_COMPLETED)
                for task in done:
                    task.result()
            finally:
                self.stopping = True
                accepting.cancel()
                health.cancel()
                stop.cancel()
                await asyncio.gather(accepting, health, stop, return_exceptions=True)
                listening.close()
                await asyncio.gather(*self.connections, return_exceptions=True)
                (self.directory / "scanner-health.json").unlink(missing_ok=True)
