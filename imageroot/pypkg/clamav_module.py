"""NS8 inventory, boot and management for the private scanner."""

from contextlib import contextmanager
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import tempfile
import time

import agent
from clamav_scanner import (
    MAX_BYTES, MAX_CONSUMERS, PROBE_VALIDITY, REASONS, SCAN_PATH, atomic_write,
    read_json, tls_context, write_json,
)

STATE = Path(os.environ["AGENT_STATE_DIR"])
POLICY = STATE / "policy.json"
GRANTS = STATE / "grants.json"
BACKUP_LINKS = STATE / "scanner-backup-links.json"
PENDING_LINKS = STATE / "scanner-pending-links.json"
TLS = STATE / "tls"
INCOMING = STATE / "incoming-tls"
AGENT_ID = os.environ["AGENT_ID"]
MODULE_ID = os.environ["MODULE_ID"]
MODULE_UUID = os.environ["MODULE_UUID"]
NODE_ID = os.environ["NODE_ID"]
SERVICE_KEY = f"{AGENT_ID}/srv/tcp/clamav-scan"
EVENT = f"{AGENT_ID}/event/service-clamav-scan-changed"
DEFAULTS = {"max_bytes": MAX_BYTES, "warning_hours": 24, "hard_hours": 72}
DNS_NAME = re.compile(r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
MODULE_PATTERN = re.compile(r"[a-z][a-z0-9-]{0,62}[0-9]")
UUID_PATTERN = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")
VERIFIER = re.compile(r"[a-f0-9]{64}")
HISTORY_FIELDS = {"consumer_module_id", "consumer_module_uuid"}


class ConfigurationError(Exception):
    def __init__(self, parameter, error):
        self.parameter = parameter
        self.error = error


@contextmanager
def lock():
    with (STATE / "scanner.lock").open("ab") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        yield


@contextmanager
def lock_backup():
    # Share the core's module-backup lock. Otherwise TLS rotation could
    # remove the old bundle while Restic still reads the previous policy.
    with (STATE / ".module-backup.lock").open("ab") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ConfigurationError("action", "backup_in_progress") from None
        yield


def redis(*, privileged=False):
    return agent.redis_connect(privileged=privileged, socket_timeout=5, socket_connect_timeout=3)


def mesh_settings(rdb):
    address = ipaddress.IPv4Address(rdb.hget(f"node/{NODE_ID}/vpn", "ip_address"))
    network = ipaddress.IPv4Network(rdb.get("cluster/network"), strict=False)
    if address not in network or not address.is_private or address.is_loopback:
        raise ValueError("No private NS8 mesh address")
    port = int(os.environ["TCP_PORT"])
    if not 1024 <= port <= 65535:
        raise ValueError("Invalid allocated scanner port")
    return {"host": str(address), "port": port, "network": str(network)}


def publish(policy=None):
    with redis(privileged=True) as rdb, rdb.pipeline() as transaction:
        current = rdb.hgetall(SERVICE_KEY)
        record = {}
        if policy is not None:
            record = {
                "module_uuid": MODULE_UUID, "node": NODE_ID, "host": policy["host"],
                "port": str(policy["port"]), "tls_name": policy["tls_name"], "version": "1",
                "scheme": "https", "path": SCAN_PATH, "auth": "bearer",
                "max_bytes": str(policy["max_bytes"]),
            }
        if current == record:
            return
        transaction.delete(SERVICE_KEY)
        if record:
            transaction.hset(SERVICE_KEY, mapping=record)
        transaction.publish(EVENT, json.dumps({
            "key": SERVICE_KEY, "module_id": MODULE_ID, "module_uuid": MODULE_UUID,
        }))
        transaction.execute()


def systemctl(*arguments, check=True):
    return subprocess.run(
        ("systemctl", "--user", *arguments), timeout=25, check=check,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    ).returncode == 0


def require_operator():
    # NS8 grants these mutating actions solely to owners. Its authenticated
    # API identifies agents as module/<id> or node/<id>. The cluster's trusted
    # direct Redis CLI has no task user. Do not grant these actions to selfadm.
    caller = os.environ.get("AGENT_TASK_USER", "")
    if caller.startswith(("module/", "node/")):
        raise ConfigurationError("action", "administrator_required")


def safe_material(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("Certificate files must be owner-only regular files")
        data = stream.read(128 * 1024 + 1)
        if not data or len(data) > 128 * 1024:
            raise ValueError("Invalid certificate file size")
        return data


def certificate_valid(settings, bundle, ca):
    name = settings["tls_name"]
    try:
        ipaddress.IPv4Address(name)
    except ipaddress.AddressValueError:
        if not DNS_NAME.fullmatch(name):
            raise ConfigurationError("tls_name", "invalid_tls_name")
        try:
            addresses = {address[4][0] for address in socket.getaddrinfo(name, None)}
        except OSError:
            addresses = set()
        identity = ("-verify_hostname", name)
    else:
        addresses = {name}
        identity = ("-verify_ip", name)
    if addresses != {settings["host"]}:
        raise ConfigurationError("tls_name", "mesh_name_mismatch")

    try:
        tls_context(bundle)  # also validates that the key matches the leaf
        subprocess.run(
            ("openssl", "verify", "-purpose", "sslserver", *identity, "-CAfile", str(ca),
             "-untrusted", str(bundle), str(bundle)),
            check=True, timeout=5, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        dates = subprocess.check_output(("openssl", "x509", "-in", str(bundle), "-noout", "-enddate"),
                                        timeout=5, stderr=subprocess.DEVNULL, text=True)
        return dates.partition("=")[2].strip()
    except (OSError, ValueError, subprocess.SubprocessError):
        raise ConfigurationError("tls_name", "invalid_certificate") from None


def install_material(settings, previous, use_staged):
    TLS.mkdir(mode=0o700, exist_ok=True)
    if use_staged:
        try:
            certificate = safe_material(INCOMING / "fullchain.pem")
            key = safe_material(INCOMING / "privkey.pem")
            roots = safe_material(INCOMING / "ca.pem")
        except (OSError, ValueError):
            raise ConfigurationError("tls_name", "tls_files_required") from None
        bundle = certificate.rstrip() + b"\n" + key.rstrip() + b"\n"
        with tempfile.TemporaryDirectory(dir=TLS) as name:
            work = Path(name)
            atomic_write(work / "bundle.pem", bundle)
            atomic_write(work / "ca.pem", roots)
            settings["certificate_expiry"] = certificate_valid(settings, work / "bundle.pem", work / "ca.pem")
        fingerprint = hashlib.sha256(certificate + b"\x00" + roots).hexdigest()
        atomic_write(TLS / (fingerprint + ".pem"), bundle)
        atomic_write(TLS / (fingerprint + ".ca"), roots)
    else:
        fingerprint = previous.get("certificate")
        if fingerprint is None:
            raise ConfigurationError("tls_name", "tls_files_required")
        settings["certificate_expiry"] = certificate_valid(
            settings, TLS / (fingerprint + ".pem"), TLS / (fingerprint + ".ca"),
        )
    settings["certificate"] = fingerprint


def configure(data):
    require_operator()
    with lock_backup(), lock(), redis() as rdb:
        previous = read_json(POLICY, {})
        settings = DEFAULTS | previous | {key: data[key] for key in DEFAULTS if key in data}
        settings.update(mesh_settings(rdb))
        settings["tls_name"] = data["tls_name"].lower()
        if settings["warning_hours"] >= settings["hard_hours"]:
            raise ConfigurationError("warning_hours", "age_order")
        use_staged = (INCOMING / "fullchain.pem").exists() or (
            not previous.get("certificate") and (INCOMING / "privkey.pem").exists()
        )
        install_material(settings, previous, use_staged)
        if settings != previous or not systemctl("is-active", "clamav.service", check=False):
            publish()
            systemctl("stop", "clamav.service")
            write_json(POLICY, settings)
            try:
                systemctl("enable", "--now", "freshclam.timer")
                systemctl("enable", "clamav.service")
                start_gateway(settings)
            except (OSError, subprocess.SubprocessError):
                systemctl("stop", "clamav.service", check=False)
                if previous:
                    write_json(POLICY, previous)
                    try:
                        start_gateway(previous)
                    except (OSError, subprocess.SubprocessError):
                        pass
                else:
                    POLICY.unlink(missing_ok=True)
                raise
        if use_staged:
            for name in ("fullchain.pem", "privkey.pem", "ca.pem"):
                (INCOMING / name).unlink(missing_ok=True)
        for file in TLS.iterdir():
            if file.is_file() and file.stem != settings["certificate"]:
                file.unlink()


def start_gateway(policy):
    systemctl("start", "clamav.service")
    # A Type=simple start completes before bind(); ensure TLS really answers
    # with the saved trust anchor, identity and chain before publishing.
    import ssl

    context = ssl.create_default_context(cafile=str(TLS / (policy["certificate"] + ".ca")))
    for _ in range(20):
        try:
            with socket.create_connection((policy["host"], policy["port"]), timeout=0.35) as connection:
                with context.wrap_socket(connection, server_hostname=policy["tls_name"]):
                    break
        except OSError:
            time.sleep(0.1)
    else:
        raise subprocess.CalledProcessError(1, "start HTTPS scanner")
    publish(policy)


def scrub_context(data):
    # New UI/CLI callers wrap the verifier in a field ending in "secret", so
    # the NS8 agent masks it before the task starts. Also scrub the flat V1
    # spelling, which older agents' suffix-based masker does not recognize.
    task_id = os.environ.get("AGENT_TASK_ID", "")
    if not UUID_PATTERN.fullmatch(task_id):
        return
    key = f"task/{AGENT_ID}/{task_id}/context"
    with redis(privileged=True) as rdb:
        saved = rdb.get(key)
        if saved:
            context = json.loads(saved)
            context["data"] = {
                field: data[field] for field in HISTORY_FIELDS
                if isinstance(data.get(field), str)
                and (MODULE_PATTERN if field.endswith("_id") else UUID_PATTERN).fullmatch(data[field])
            }
            rdb.set(key, json.dumps(context), xx=True, keepttl=True)


def authorize(data):
    if not isinstance(data, dict):
        raise ConfigurationError("action", "invalid_input")
    scrub_context(data)
    require_operator()
    module = data.get("consumer_module_id")
    uuid = data.get("consumer_module_uuid")
    secret = data.get("grant_secret", {})
    verifier = data.get("token_sha256")
    if verifier is None and isinstance(secret, dict):
        verifier = secret.get("token_sha256")
    if not isinstance(module, str) or not MODULE_PATTERN.fullmatch(module) or module == MODULE_ID:
        raise ConfigurationError("consumer_module_id", "unknown_consumer")
    if not isinstance(uuid, str) or not UUID_PATTERN.fullmatch(uuid):
        raise ConfigurationError("consumer_module_uuid", "unknown_consumer")
    if not isinstance(verifier, str) or not VERIFIER.fullmatch(verifier):
        raise ConfigurationError("token_sha256", "invalid_verifier")
    with lock(), redis() as rdb:
        if not rdb.hexists("cluster/module_node", module) or rdb.hget("cluster/module_uuid", module) != uuid:
            raise ConfigurationError("consumer_module_uuid", "unknown_consumer")
        grants = read_json(GRANTS, {})
        if uuid not in grants and len(grants) >= MAX_CONSUMERS:
            raise ConfigurationError("consumer_module_uuid", "consumer_limit")
        # Reject accidental token reuse across two consumer identities.
        if any(grant["verifier"] == verifier for key, grant in grants.items() if key != uuid):
            raise ConfigurationError("token_sha256", "verifier_in_use")
        current = grants.get(uuid, {})
        if current.get("verifier") != verifier or current.get("module_id") != module:
            grants[uuid] = {"module_id": module, "verifier": verifier, "changed_at": int(time.time())}
            write_json(GRANTS, grants)
        forget_pending(uuid)


def revoke(data):
    require_operator()
    with lock():
        grants = read_json(GRANTS, {})
        uuid = data["consumer_module_uuid"]
        if grants.pop(uuid, None) is not None:
            write_json(GRANTS, grants)
        forget_pending(uuid)


def forget_pending(uuid):
    pending = read_json(PENDING_LINKS, {})
    if pending.pop(uuid, None) is not None:
        write_json(PENDING_LINKS, pending)


def public_grants():
    return {
        uuid: {"module_id": grant["module_id"], "changed_at": grant["changed_at"]}
        for uuid, grant in read_json(GRANTS, {}).items()
    }


def dump_links():
    with lock():
        write_json(BACKUP_LINKS, read_json(PENDING_LINKS, {}) | public_grants())


def removed_consumer(data):
    module_id = data.get("module", "")
    if not MODULE_PATTERN.fullmatch(module_id):
        return
    with lock(), redis() as rdb:
        current = rdb.hget("cluster/module_uuid", module_id)
        for path in (GRANTS, PENDING_LINKS):
            grants = read_json(path, {})
            remaining = {uuid: grant for uuid, grant in grants.items() if grant["module_id"] != module_id or uuid == current}
            if remaining != grants:
                write_json(path, remaining)


def health():
    current = read_json(STATE / "scanner-health.json", {})
    if time.time() - current.get("observed_at", 0) >= PROBE_VALIDITY:
        current["ready"] = False
    current["update"] = read_json(STATE / "freshclam-status.json", {})
    return current


def configuration():
    policy = read_json(POLICY, {})
    grants = public_grants()
    pending = read_json(PENDING_LINKS, {})
    status = health()
    with redis() as rdb:
        endpoint = rdb.hgetall(SERVICE_KEY)
    return {
        **{key: policy.get(key, default) for key, default in DEFAULTS.items()},
        "configured": bool(endpoint), "host": endpoint.get("host"), "port": endpoint.get("port"),
        "tls_name": policy.get("tls_name"), "certificate_expiry": policy.get("certificate_expiry"),
        "consumers": [
            {"module_uuid": uuid, **grant}
            for uuid, grant in sorted(grants.items())
        ],
        "pending_consumers": [
            {"module_uuid": uuid, **grant}
            for uuid, grant in sorted(pending.items()) if uuid not in grants
        ],
        "health": {key: status.get(key) for key in (
            "ready", "stale", "engine_version", "database_version", "signature_age_seconds", "probe_error", "update",
        )},
    }


def reconcile():
    with lock(), redis() as rdb:
        policy = read_json(POLICY, {})
        if not policy:
            publish()
            return
        updated = policy | mesh_settings(rdb)
        try:
            install_material(updated, policy, False)
        except ConfigurationError:
            publish()
            systemctl("stop", "clamav.service")
            return
        if updated != policy:
            publish()
            systemctl("stop", "clamav.service")
            write_json(POLICY, updated)
        if not systemctl("is-active", "clamav.service", check=False) or not rdb.exists(SERVICE_KEY):
            start_gateway(updated)


def restore(clone):
    with lock():
        GRANTS.unlink(missing_ok=True)
        publish()
        if clone:
            # The inherited clone finalizer may restore service enablement.
            # Without a policy the gateway has no listener until new TLS is installed.
            POLICY.unlink(missing_ok=True)
            PENDING_LINKS.unlink(missing_ok=True)
        elif BACKUP_LINKS.exists():
            BACKUP_LINKS.replace(PENDING_LINKS)
        BACKUP_LINKS.unlink(missing_ok=True)
        systemctl("enable", "--now", "freshclam.timer", "scanner-discovery.timer")
        if POLICY.exists():
            systemctl("enable", "clamav.service")
    if not clone:
        reconcile()


def destroy():
    systemctl("disable", "--now", "scanner-discovery.timer", check=False)
    systemctl("stop", "scanner-discovery.service", check=False)
    with lock():
        publish()
        GRANTS.unlink(missing_ok=True)
        systemctl("disable", "--now", "freshclam.timer", "clamav.service", check=False)
        systemctl("stop", "freshclam.service", "clamd.service")


def metrics():
    status = health()
    print("# TYPE clamav_scanner_ready gauge")
    print(f"clamav_scanner_ready {int(bool(status.get('ready')))}")
    age = status.get("signature_age_seconds")
    if age is not None:
        print("# TYPE clamav_signature_age_seconds gauge")
        print(f"clamav_signature_age_seconds {max(0, int(time.time()) - status['observed_at']) + age}")
    print("# TYPE clamav_scan_requests_total counter")
    for reason in ("clean", "infected", *REASONS.values()):
        count = status.get("counts", {}).get(reason, 0)
        print(f'clamav_scan_requests_total{{outcome="{reason}"}} {count}')
    print("# TYPE clamav_scan_duration_seconds summary")
    print(f"clamav_scan_duration_seconds_sum {status.get('scan_seconds', 0)}")
    print(f"clamav_scan_duration_seconds_count {status.get('scan_count', 0)}")


def action(function):
    try:
        function()
    except ConfigurationError as error:
        agent.set_status("validation-failed")
        print(json.dumps([{"parameter": error.parameter, "error": error.error}]))
        sys.exit(10)
    except (OSError, subprocess.SubprocessError, ValueError):
        print("ClamAV operation did not complete", file=sys.stderr)
        sys.exit(1)
