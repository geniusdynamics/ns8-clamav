"""Run only in a disposable NS8 QEMU guest as root."""

import hashlib
import http.client
import ipaddress
import json
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time

from fixtures import EICAR, message


def command(*args, data=None, check=True, report_error=True, timeout=300):
    result = subprocess.run(args, input=data, text=True, capture_output=True, timeout=timeout)
    if check and result.returncode:
        detail = (result.stderr[-1500:] + result.stdout[-1000:]) if report_error else "protected action failed"
        raise AssertionError(f"{args[:4]} failed ({result.returncode}): {detail}")
    return result


def task(path, data=None, *, private=False):
    response = command("api-cli", "run", path, "--data", "-", data=json.dumps(data or {}),
                       report_error=not private, timeout=540)
    return json.loads(response.stdout) if response.stdout.strip() else None


def module(id_, *args, **kwargs):
    return command("runagent", "-m", id_, *args, **kwargs)


def install(image):
    return task("cluster/add-module", {"image": image, "node": 1})["module_id"]


def wait_for(call, check, seconds, description):
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        last = call()
        if check(last):
            return last
        time.sleep(3)
    raise AssertionError(f"{description}: {last}")


def configuration(id_):
    return task(f"module/{id_}/get-configuration")


def uuid(id_):
    return module(id_, "printenv", "MODULE_UUID").stdout.strip()


def scan(configuration, ca, token=None, body=None):
    context = ssl.create_default_context(cafile=str(ca))
    client = http.client.HTTPSConnection(configuration["tls_name"], int(configuration["port"]),
                                         context=context, timeout=8)
    headers = {"Content-Type": "application/octet-stream"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        client.request("POST", "/v1/scan", headers=headers, body=body or message())
        result = client.getresponse()
        return result.status, json.loads(result.read())
    finally:
        client.close()


def certificate(workdir, address):
    workdir.mkdir()
    key, ca = workdir / "key.pem", workdir / "ca.pem"
    command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-days", "1", "-subj", "/CN=ClamAV disposable VM fixture",
            "-addext", f"subjectAltName=IP:{address}", "-keyout", str(key), "-out", str(ca), timeout=10)
    return key, ca


def configure(id_, address, key, ca):
    for name, source in (("privkey.pem", key), ("fullchain.pem", ca), ("ca.pem", ca)):
        module(id_, "sh", "-c", 'umask 077; cat > "$1"', "sh", f"incoming-tls/{name}", data=source.read_text())
    task(f"module/{id_}/configure-module", {"tls_name": address})
    result = configuration(id_)
    assert result["configured"] and result["host"] == address and not result["consumers"], result
    return result


def grant(provider, consumer_id, consumer_uuid, token):
    verifier = hashlib.sha256(token.encode()).hexdigest()
    task(f"module/{provider}/authorize-scan-consumer", {
        "consumer_module_id": consumer_id, "consumer_module_uuid": consumer_uuid,
        "grant_secret": {"token_sha256": verifier},
    }, private=True)
    return verifier


def discovery(id_):
    return task(f"module/{id_}/list-service-providers", {"service": "clamav-scan", "transport": "tcp"})


def main(image, directory):
    modules = []
    repository = None
    try:
        cluster = task("cluster/list-cluster-backup-endpoints")
        backup_url = cluster["endpoints"][0]["url"]
        mesh = str(ipaddress.IPv4Address(backup_url.split("/")[-1].split(":")[0]))
        primary = install(image)
        modules.append(primary)
        secondary = install(image)
        modules.append(secondary)
        first_key, first_ca = certificate(directory / "first", mesh)
        second_key, second_ca = certificate(directory / "second", mesh)
        assert not configuration(primary)["configured"]
        first = configure(primary, mesh, first_key, first_ca)
        second = configure(secondary, mesh, second_key, second_ca)
        assert first["port"] != second["port"]
        records = {item["module_id"]: item for item in discovery(primary)}
        for id_, result in ((primary, first), (secondary, second)):
            record = records[id_]
            assert record["module_uuid"] == uuid(id_)
            assert {field: record[field] for field in ("path", "version", "scheme", "auth")} == {
                "path": "/v1/scan", "version": "1", "scheme": "https", "auth": "bearer",
            }
            assert record["port"] == result["port"]
        listeners = command("ss", "-H", "-lnt", f"sport = :{first['port']}").stdout.splitlines()
        assert len(listeners) == 1 and f"{mesh}:{first['port']}" in listeners[0], listeners
        public = command("ip", "-4", "-o", "addr", "show", "scope", "global").stdout
        for line in public.splitlines():
            address = line.split()[3].partition("/")[0]
            if address != mesh:
                with socket.socket() as disconnected:
                    disconnected.settimeout(1)
                    assert disconnected.connect_ex((address, int(first["port"]))) != 0
        print("Two real private HTTPS listeners, distinct ports and discovery records")

        # Pick a separate already installed module as the second consumer.
        installed = json.loads(command("runagent", "python3", "-c",
            "import agent,json; print(json.dumps(agent.redis_connect().hgetall('cluster/module_node')))").stdout)
        consumer = next(item for item, node in installed.items()
                        if item not in modules and node == "1")
        second_uuid, consumer_uuid = uuid(secondary), uuid(consumer)
        old, rotated, other, secondary_token = [secrets.token_urlsafe(32) for _ in range(4)]
        verifier = grant(primary, secondary, second_uuid, old)
        grant(primary, consumer, consumer_uuid, other)
        grant(secondary, primary, uuid(primary), secondary_token)
        assert scan(first, first_ca)[0] == 401
        assert scan(first, first_ca, secondary_token)[0] == 401
        assert scan(second, second_ca, old)[0] == 401
        wait_for(lambda: configuration(primary)["health"], lambda health: health["ready"], 210,
                 "official FreshClam definitions did not become ready")
        assert scan(first, first_ca, old) == (200, {"verdict": "clean"})
        assert scan(first, first_ca, old, message(EICAR)) == (200, {"verdict": "infected"})
        grant(primary, secondary, second_uuid, rotated)
        assert scan(first, first_ca, old)[0] == 401
        assert scan(first, first_ca, rotated)[0] == 200
        assert scan(first, first_ca, other)[0] == 200
        for _ in range(2):
            task(f"module/{primary}/revoke-scan-consumer", {"consumer_module_uuid": second_uuid})
        assert scan(first, first_ca, rotated)[0] == 401
        assert scan(first, first_ca, other)[0] == 200
        attempt = module(secondary, "api-cli", "run", f"module/{primary}/authorize-scan-consumer",
                         "--data", "-", data=json.dumps({
                             "consumer_module_id": secondary,
                             "consumer_module_uuid": second_uuid,
                             "grant_secret": {"token_sha256": verifier},
                         }), check=False)
        assert attempt.returncode != 0, "A consumer must not be able to self-authorize"
        assert all(value not in json.dumps(configuration(primary)) + json.dumps(discovery(primary))
                   for value in (verifier, old, other))
        metrics = module(primary, "export-metrics").stdout
        assert "clamav_scanner_ready 1" in metrics
        assert all(value not in metrics for value in (old, other, consumer_uuid, str(EICAR)))
        assert module(primary, "stat", "-c", "%a", "grants.json").stdout.strip() == "600"
        print("Official engine: clean and EICAR; distinct grants, rotation, revocation and redacted metrics")

        # Fresh repositories have no stable release to upgrade from. Force
        # the installed image through NS8's real update path to check hooks.
        engine_invocation = ("systemctl", "--user", "show", "--property=InvocationID", "--value", "clamd.service")
        before_update = module(primary, *engine_invocation).stdout.strip()
        assert before_update
        task("cluster/update-module", {"module_url": image, "instances": [primary], "force": True})
        wait_for(lambda: configuration(primary)["health"], lambda health: health["ready"], 75,
                 "scanner did not recover after NS8 update")
        after_update = module(primary, *engine_invocation).stdout.strip()
        assert after_update and before_update != after_update, "NS8 update did not restart the engine"
        assert scan(first, first_ca, other)[0] == 200 and scan(first, first_ca, rotated)[0] == 401
        print("NS8 update restarted the provider with its original policy and active grants")

        clone = task("cluster/clone-module", {"module": primary, "node": 1, "replace": False})["module_id"]
        modules.append(clone)
        assert uuid(clone) != uuid(primary)
        cloned = configuration(clone)
        assert not cloned["configured"] and not cloned["consumers"]
        assert module(clone, "test", "!", "-d", "tls", check=False).returncode == 0
        command("remove-module", "--no-preserve", clone, timeout=360)
        modules.remove(clone)
        print("Clone created with new identity and no inherited credentials or TLS")

        repository = task("cluster/add-backup-repository", {
            "name": "ClamAV CI", "provider": "cluster", "url": backup_url, "password": "", "parameters": {},
        })["id"]
        backup = task("cluster/add-backup", {"name": "ClamAV CI", "instances": [primary],
            "repository": repository, "schedule": "daily", "retention": 1, "enabled": True})
        assert isinstance(backup, int)
        task("cluster/run-backup", {"id": backup})
        path = f"clamav/{uuid(primary)}"
        snapshots = task("cluster/read-backup-snapshots", {"repository": repository, "path": path})
        assert snapshots
        command("remove-module", "--no-preserve", primary, timeout=360)
        modules.remove(primary)
        assert primary not in {record["module_id"] for record in discovery(secondary)}
        restored = task("cluster/restore-module", {
            "repository": repository, "path": path, "snapshot": snapshots[-1]["id"], "node": 1, "replace": False,
        })["module_id"]
        modules.append(restored)
        restored_config = configuration(restored)
        assert restored_config["configured"] and not restored_config["consumers"]
        assert [item["module_uuid"] for item in restored_config["pending_consumers"]] == [consumer_uuid]
        assert scan(restored_config, first_ca, other)[0] == 401
        grant(restored, secondary, second_uuid, old)
        wait_for(lambda: configuration(restored)["health"], lambda health: health["ready"], 210,
                 "restored instance did not rebuild fresh official definitions")
        assert scan(restored_config, first_ca, old)[0] == 200
        assert scan(restored_config, first_ca, rotated)[0] == 401
        print("Encrypted NS8 restore retained TLS/policy, rebuilt definitions and did not revive grants")
    except Exception:
        for id_ in modules:
            print(module(id_, "systemctl", "--user", "--no-pager", "status", "clamav.service",
                         "clamd.service", "freshclam.service", check=False).stdout, file=sys.stderr)
        raise
    finally:
        for id_ in reversed(modules):
            command("remove-module", "--no-preserve", id_, check=False, timeout=360)
        if repository:
            command("api-cli", "run", "cluster/remove-backup-repository", "--data", "-",
                    data=json.dumps({"id": repository}), check=False)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="fixtures-", dir=Path(__file__).parent) as work:
        main(sys.argv[1], Path(work))
