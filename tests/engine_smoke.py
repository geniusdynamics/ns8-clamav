"""Run the production gateway and pinned clamd in disposable local resources."""

import argparse
import asyncio
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time

from clamav_scanner import Clamd, Gateway, MAX_BYTES, RequestError, read_json, verdict, write_json
from fixtures import EICAR, limited_archive, message

ROOT = Path(__file__).resolve().parents[1]
IMAGE = re.search(r"org\.nethserver\.images=(docker\.io/clamav/clamav:[^\"]+)",
                  (ROOT / "build-images.sh").read_text())[1]


def wait_for(check, timeout, label):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.25)
    raise AssertionError(label)


def https(port, trust, body, credential=None, *, chunked=False, method="POST", path="/v1/scan", length=None):
    client = http.client.HTTPSConnection("127.0.0.1", port, context=trust, timeout=5)
    headers = {"Content-Type": "application/octet-stream"}
    if credential is not None:
        headers["Authorization"] = "Bearer " + credential
    if length is not None:
        headers["Content-Length"] = str(length)
    try:
        client.request(method, path, body=body, headers=headers, encode_chunked=chunked)
        result = client.getresponse()
        return result.status, json.loads(result.read())
    finally:
        client.close()


def run(directory, offline):
    def mounted(source, target, mode="z"):
        return f"--volume={source}:{target}:{mode}"

    name = f"clamav-smoke-{os.getpid()}"
    output = directory / "engine.log"
    definitions = directory / "definitions"
    definitions.mkdir()
    socket_dir = directory / "socket"
    socket_dir.mkdir()
    etc = ROOT / "imageroot/etc"
    common = [
        "podman", "run", "--rm", "--userns=keep-id:uid=100,gid=101", "--user=100:101",
        "--read-only", "--image-volume=ignore", "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--env=TZ=UTC", "--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=256m,mode=1777",
        mounted(etc / "clamd.conf", "/etc/clamav/scanner-clamd.conf", "ro,z"),
        mounted(socket_dir, "/scanner-socket"),
    ]
    if offline:
        # Plain marker definition for the real daemon. The separate test
        # subclass only substitutes the official daily VERSION metadata.
        (definitions / "fixture.ndb").write_text(f"NS8.Test.Marker:0:*:{EICAR.hex()}\n")
    else:
        subprocess.run([
            *common, "--name", name + "-freshclam", mounted(definitions, "/definitions"),
            mounted(etc / "freshclam.conf", "/etc/clamav/scanner-freshclam.conf", "ro,z"),
            "--entrypoint=/usr/bin/freshclam", IMAGE, "--config-file=/etc/clamav/scanner-freshclam.conf",
        ], check=True, timeout=180)

    tls = directory / "tls"
    tls.mkdir()
    root = directory / "test-ca.pem"
    key = directory / "test-key.pem"
    subprocess.run([
        "openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-days", "1", "-subj", "/CN=ClamAV container test",
        "-addext", "subjectAltName=IP:127.0.0.1",
        "-keyout", str(key), "-out", str(root),
    ], check=True, capture_output=True)
    (tls / "test.pem").write_bytes(root.read_bytes() + key.read_bytes())
    trust = ssl.create_default_context(cafile=str(root))

    first, second, rotated, wrong = [secrets.token_urlsafe(32) for _ in range(4)]

    def grants(*tokens):
        write_json(directory / "grants.json", {
            str(index): {"verifier": hashlib.sha256(token.encode()).hexdigest()}
            for index, token in enumerate(tokens)
        })

    with socket.socket() as available:
        available.bind(("127.0.0.1", 0))
        port = available.getsockname()[1]
    write_json(directory / "policy.json", {
        "host": "127.0.0.1", "port": port, "network": "127.0.0.0/8",
        "max_bytes": MAX_BYTES, "warning_hours": 24, "hard_hours": 72,
        "certificate": "test",
    })
    grants(first, second)
    gateway = None
    with output.open("w+") as log:
        clamd = subprocess.Popen([
            *common, "--name", name, "--network=none", "--memory=1536m",
            mounted(definitions, "/definitions", "ro,z"), "--entrypoint=/usr/sbin/clamd",
            IMAGE, "--config-file=/etc/clamav/scanner-clamd.conf",
        ], stdout=log, stderr=log)
        try:
            gateway = subprocess.Popen([
                sys.executable,
                str(Path(__file__).resolve() if offline else ROOT / "imageroot/bin/scanner-gateway"),
                *(["--offline-gateway"] if offline else []),
            ], cwd=directory)
            wait_for(lambda: read_json(directory / "scanner-health.json", {}).get("ready"), 75,
                     "gateway did not observe freshly loaded signatures and a probe scan")
            # Read the official daemon's real early quota reply, on the
            # isolated fixture socket. No oversized data has to be sent.
            with socket.socket(socket.AF_UNIX) as engine:
                engine.settimeout(3)
                engine.connect(str(socket_dir / "clamd.sock"))
                engine.sendall(b"zINSTREAM\0" + struct.pack(">I", MAX_BYTES + 1))
                reply = engine.makefile("rb").read(1024)
                assert reply == b"INSTREAM size limit exceeded. ERROR\0", reply
                try:
                    verdict(reply[:-1])
                except RequestError as error:
                    assert error.status == 413
                else:
                    raise AssertionError("daemon quota violation returned a verdict")
            clean = ("clean", 200)
            infected = ("infected", 200)
            unauth = ("unauthorized", 401)

            def expect(expected, payload, token=None, **kwargs):
                status, result = https(port, trust, payload, token, **kwargs)
                assert (next(iter(result.values())), status) == expected, (status, result, expected)

            sample = message()
            expect(unauth, sample)
            expect(unauth, sample, wrong)
            expect(clean, sample, first)
            expect(clean, iter([sample[:25], sample[25:]]), second, chunked=True)
            expect(infected, message(EICAR), first)
            expect(("method_not_allowed", 405), b"", first, method="GET")
            expect(("not_found", 404), sample, first, path="/reload")
            # The HTTP limit permits these requests; a saturated/slow real
            # engine may defer rather than finish a scan in the hard budget.
            for size in (MAX_BYTES - 1, MAX_BYTES):
                status, result = https(port, trust, b"\0" * size, first)
                assert (status, result) in (
                    (200, {"verdict": "clean"}),
                    (422, {"error": "incomplete"}),
                    (503, {"error": "unavailable"}),
                ), (size, status, result)
            # Send only the header for an oversize fixed-length body: the
            # provider is required to reject before consuming payload bytes.
            expect(("too_large", 413), None, first, length=MAX_BYTES + 1)
            with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
                with trust.wrap_socket(connection, server_hostname="127.0.0.1") as tls_socket:
                    tls_socket.sendall(
                        b"POST /v1/scan HTTP/1.1\r\nContent-Type: application/octet-stream\r\n"
                        + f"Authorization: Bearer {first}\r\n".encode()
                        + b"Transfer-Encoding: chunked\r\n\r\n"
                        + f"{MAX_BYTES + 1:x}\r\n".encode()
                    )
                    reply = http.client.HTTPResponse(tls_socket)
                    reply.begin()
                    assert reply.status == 413, reply.status
            expect(("incomplete", 422), message(limited_archive(), "fixture.zip"), first)
            if shutil.which("zip"):
                (directory / "innocent.txt").write_text("An innocuous encrypted fixture.")
                subprocess.run(["zip", "-q", "-P", "fixture-only", "encrypted.zip", "innocent.txt"],
                               cwd=directory, check=True)
                expect(("incomplete", 422),
                       message((directory / "encrypted.zip").read_bytes(), "encrypted.zip"), first)
            grants(rotated, second)
            expect(unauth, sample, first)
            expect(clean, sample, rotated)
            expect(clean, sample, second)
            grants(second)
            expect(unauth, sample, rotated)
            subprocess.run(["podman", "stop", "-t", "3", name], check=True, capture_output=True)
            expect(("unavailable", 503), sample, second)
            print(f"Passed real clamd + HTTPS ({'offline fixture' if offline else 'official FreshClam databases'})")
        except Exception:
            log.seek(0)
            print(log.read()[-5000:], file=sys.stderr)
            raise
        finally:
            if gateway:
                gateway.terminate()
                gateway.wait(timeout=10)
            subprocess.run(["podman", "rm", "-f", "--ignore", name, name + "-freshclam"],
                           check=False, capture_output=True)
            clamd.wait(timeout=10)


class FixtureClamd(Clamd):
    async def probe(self):
        from clamav_scanner import PROBE_MESSAGE

        async def sample():
            yield PROBE_MESSAGE

        if await self.scan(sample()) != "clean":
            raise ValueError("Offline definition probe failed")
        return {"engine_version": "1.5.5", "database_version": 1, "database_timestamp": int(time.time())}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--offline-gateway", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.offline_gateway:
        gateway = Gateway(Path.cwd(), read_json(Path("policy.json"), {}))
        gateway.clamd = FixtureClamd(gateway.clamd.path)
        asyncio.run(gateway.serve())
    else:
        with tempfile.TemporaryDirectory(prefix="clamav-smoke-") as temporary:
            run(Path(temporary), args.offline)
