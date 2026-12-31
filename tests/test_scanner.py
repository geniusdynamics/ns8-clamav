import asyncio
import hashlib
import secrets
import tempfile
import time
import unittest
from pathlib import Path

from clamav_scanner import (
    Clamd, ClamdProtocolError, Gateway, RequestError, authorized, body_chunks, framing,
    parse_version, verdict, write_json,
)


class ScannerTests(unittest.TestCase):
    def test_verdicts_fail_closed(self):
        self.assertEqual(verdict(b"stream: OK"), "clean")
        self.assertEqual(verdict(b"stream: Test-Signature.UNOFFICIAL FOUND"), "infected")
        for reply, status in (
            (b"stream: Heuristics.Encrypted.Zip FOUND", 422),
            (b"stream: Heuristics.Limits.Exceeded.MaxScanSize FOUND", 422),
            (b"stream: Heuristics.Broken.Media FOUND", 422),
            (b"INSTREAM size limit exceeded. ERROR", 413),
            (b"stream: Exceeded time limit ERROR", 422),
            (b"stream: Exceeded max recursion depth ERROR", 422),
            (b"stream: Exceeded max scan size ERROR", 422),
            (b"stream: Exceeded max scan files ERROR", 422),
            (b"stream: Bad format or broken data ERROR", 422),
            (b"stream: Can't unpack some data ERROR", 422),
            (b"stream: Can't parse data ERROR", 422),
            (b"stream: Can't create temporary file ERROR", 503),
            (b"stream: Can't allocate memory ERROR", 503),
            (b"stream: Can't scan ERROR", 503),
            (b"stream: internal error: Exceeded max scan size ERROR", 503),
            (b"Error writing to temporary file ERROR", 503),
            (b"INSTREAM size limit exceeded. ERROR junk", 503),
            (b"stream: OK\n", 503),
            (b"OK", 503),
        ):
            with self.subTest(reply=reply), self.assertRaises(RequestError) as error:
                verdict(reply)
            self.assertEqual(error.exception.status, status)

    def test_bearer_rotation_preserves_another_consumer(self):
        old, other, replacement = [secrets.token_urlsafe(32).encode() for _ in range(3)]
        grants = {"first": {"verifier": hashlib.sha256(old).hexdigest()},
                  "second": {"verifier": hashlib.sha256(other).hexdigest()}}
        self.assertTrue(authorized(b"Bearer " + old, grants))
        self.assertTrue(authorized(b"Bearer " + other, grants))
        self.assertFalse(authorized(b"", grants))
        self.assertFalse(authorized(b"Bearer " + replacement, grants))
        grants["first"]["verifier"] = hashlib.sha256(replacement).hexdigest()
        self.assertFalse(authorized(b"Bearer " + old, grants))
        self.assertTrue(authorized(b"Bearer " + replacement, grants))
        self.assertTrue(authorized(b"Bearer " + other, grants))
        del grants["first"]
        self.assertFalse(authorized(b"Bearer " + replacement, grants))

    def test_fixed_length_and_conflicting_framing(self):
        headers = {b"content-type": b"application/octet-stream", b"content-length": b"3"}
        self.assertEqual(framing(headers, 3), 3)
        for extra, expected in (
            ({b"content-length": b"4"}, 413),
            ({b"transfer-encoding": b"chunked"}, 400),
            ({b"content-encoding": b"gzip"}, 415),
        ):
            with self.assertRaises(RequestError) as error:
                framing(headers | extra, 3)
            self.assertEqual(error.exception.status, expected)

    def test_freshness_is_based_on_loaded_version(self):
        loaded = parse_version(b"ClamAV 1.5.5/28226/Wed Jan  3 14:27:13 2024")
        self.assertEqual(loaded["database_version"], 28226)
        self.assertEqual(loaded["database_timestamp"], 1704292033)
        with self.assertRaises(ValueError):
            parse_version(b"ClamAV 1.5.5")
        with self.assertRaises(ValueError):
            parse_version(b"ClamAV 1.5.5/9/Sun Jan  1 00:00:00 2090")
        gateway = Gateway(Path("."), {"warning_hours": 24, "hard_hours": 72})
        gateway.health = loaded
        gateway.checked_at = time.monotonic()
        self.assertFalse(gateway.readiness()["ready"])
        gateway.health["database_timestamp"] = int(time.time()) - 25 * 3600
        self.assertTrue(gateway.readiness()["ready"])
        self.assertTrue(gateway.readiness()["stale"])
        gateway.checked_at -= 20
        self.assertFalse(gateway.readiness()["ready"])

    def test_state_written_private_and_atomically_replaced(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "grants.json"
            write_json(path, {"old": 1})
            with path.open() as previous:
                write_json(path, {"new": 2})
                self.assertEqual(previous.read(), '{"old":1}')
            self.assertEqual(path.read_text(), '{"new":2}')
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)


class AsyncScannerTests(unittest.IsolatedAsyncioTestCase):
    async def test_chunked_actual_length_and_truncation(self):
        async def decode(raw, maximum):
            reader = asyncio.StreamReader()
            reader.feed_data(raw)
            reader.feed_eof()
            return b"".join([chunk async for chunk in body_chunks(reader, None, maximum)])

        self.assertEqual(await decode(b"2\r\nab\r\n1\r\nc\r\n0\r\n\r\n", 3), b"abc")
        with self.assertRaises(RequestError) as error:
            await decode(b"2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n", 3)
        self.assertEqual(error.exception.status, 413)
        with self.assertRaises(asyncio.IncompleteReadError):
            await decode(b"2\r\na", 3)

    async def test_instream_framing_and_truncated_daemon(self):
        seen = []

        async def daemon(reader, writer):
            seen.append(await reader.readexactly(10 + 4 + 3 + 4))
            writer.write(b"stream: OK")  # missing the NUL terminator
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        async def message():
            yield b"abc"

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "clamd.sock"
            async with await asyncio.start_unix_server(daemon, path=path):
                with self.assertRaises(ClamdProtocolError):
                    await Clamd(path).scan(message())
        self.assertEqual(seen, [b"zINSTREAM\0\0\0\0\x03abc\0\0\0\0"])

    async def test_authentication_and_busy_before_engine_io(self):
        gateway = Gateway(Path("."), {"max_bytes": 1024})
        gateway.readiness = lambda: {"ready": True}
        gateway.active_scans = 4
        with tempfile.TemporaryDirectory() as directory:
            gateway.directory = Path(directory)
            token = secrets.token_urlsafe(32).encode()
            write_json(gateway.directory / "grants.json", {"a": {"verifier": hashlib.sha256(token).hexdigest()}})
            for header, code in [(b"", 401), (b"Authorization: Bearer " + token + b"\r\n", 429)]:
                reader = asyncio.StreamReader()
                reader.feed_data(b"POST /v1/scan HTTP/1.1\r\n" + header +
                                 b"Content-Type: application/octet-stream\r\nContent-Length: 200\r\n\r\n")
                with self.assertRaises(RequestError) as error:
                    await asyncio.wait_for(gateway.request(reader, None), 0.1)
                self.assertEqual(error.exception.status, code)


if __name__ == "__main__":
    unittest.main()
