# ClamAV for NethServer 8

ClamAV provides a standalone malware scanner for NS8 mail providers. Each
instance reserves one TCP port and listens on its node's WireGuard address
only. It accepts HTTPS `POST /v1/scan` with a separate bearer credential per
consumer. No Traefik route or public firewall opening is installed. The
official Cisco Talos ClamAV image runs rootless; its engine only accepts
connections through a private Unix socket.

## Install and configure

Install the ClamAV application through the Software Center when available,
or install an explicitly selected test image on a disposable NS8 node:

```bash
add-module ghcr.io/geniusdynamics/clamav:feat-scanner-provider-qualification 1
```

1. Prepare a certificate for the node's WireGuard IP (IP SAN) or for a
   private DNS name resolving **only** to that address. Use a CA trusted by
   the actual consumer container. The gateway starts without a listener or
   consumer grants until configured.
2. Stage the certificate chain, private key, and trusted CA certificate
   on the provider node. From a privileged node shell, using the instance
   ID returned by install, place the files through stdin:

   ```bash
   provider=clamav1
   runagent -m "$provider" sh -c 'umask 077; mkdir -p incoming-tls; cat > incoming-tls/fullchain.pem' < fullchain.pem
   runagent -m "$provider" sh -c 'umask 077; cat > incoming-tls/privkey.pem' < privkey.pem
   runagent -m "$provider" sh -c 'umask 077; cat > incoming-tls/ca.pem' < ca.pem
   ```

3. In **Settings**, enter the TLS name and save. The action checks the key,
   name, chain, expiry, and HTTPS handshake before publishing the endpoint.
   It consumes staged files on success. To rotate the certificate, stage all
   three replacement files and save again. For a private CA, install trust on
   the consumer before changing the provider certificate. The same operation
   can run through `api-cli run module/$provider/configure-module --data -`
   with `{"tls_name":"clamav.mesh.example.org"}` on stdin.
4. Check **Status** for the active endpoint and loaded definition version
   and age. Initial download/loading can take several minutes. No usable
   definition probe or definitions beyond the hard age means the scan
   endpoint returns `503`. A failed FreshClam update is shown separately
   from definitions already loaded in the daemon.

## Grant, rotate or revoke a consumer

Generate a distinct 32-byte random URL-safe unpadded value for each
provider/consumer pair and protect it like a password. The provider receives
only the lowercase SHA-256 of the ASCII bearer text. Use **Settings →
Authorized consumers**, entering the installed module ID, UUID and verifier.
Put the original bearer only in the consumer's protected write-only setting.

```bash
umask 077
python3 -c 'import secrets; print(secrets.token_urlsafe(32), end="")' > consumer.token
sha256sum consumer.token
```

The V1 API action `authorize-scan-consumer` takes `consumer_module_id`,
`consumer_module_uuid`, and `token_sha256`. New CLI and UI clients should
nest the verifier as `{"grant_secret":{"token_sha256":"…"}}` alongside the
two identity fields, so NS8 masks it before task execution. The provider
accepts the V1 flat spelling as well and removes it from task context at
action entry. NS8 queues the verifier to dispatch the action; do not submit
the actual token or private key through any provider task. Avoid putting
the verifier in shell arguments.

Rotate by granting the same UUID a new verifier, then installing the
matching bearer on the consumer. The old bearer stops working immediately;
unrelated consumers still work. Revoke through Settings or
`revoke-scan-consumer` with `{"consumer_module_uuid":"…"}`; repeating
revocation is safe.

## Back up, restore, move and remove

- NS8 backups include intended consumer links, policy, owner-only TLS, and optional
  administrator-managed signatures in `state/local-signatures`. Use
  `.ndb`, `.hdb`, `.hsb`, or `.ldb` (up to 1 MiB per file), then restart
  `clamd.service`. Backups exclude grants, downloaded definitions, caches
  and scanner health. Protect access to the encrypted backup repository.
- Restore shows intended consumer links but always requires grants to be reauthorized. The original TLS
  material and policy are usable when the identity still matches the
  destination WireGuard address; otherwise stage new TLS and configure
  before the destination advertises. FreshClam rebuilds official definitions.
- Clones require fresh TLS and explicit grants. A move implemented by NS8 as
  clone-and-replace also drops live access; install destination TLS and
  reauthorize consumers. Expect temporary deferrals on mandatory links.
- Before removing a provider, review **Authorized consumers** and repoint
  consumers. Removing an instance removes its discovery record and grants.
  An unavailable provider must continue to be treated as unavailable by
  consumers that still reference it.

## Diagnose and verify

```bash
api-cli run "module/$provider/get-configuration" --data '{}'
api-cli run "module/$provider/list-service-providers" --data \
  '{"service":"clamav-scan","transport":"tcp"}'
runagent -m "$provider" systemctl --user status clamav.service clamd.service freshclam.service
runagent -m "$provider" systemctl --user start freshclam.service
runagent -m "$provider" export-metrics
```

See [the API and integration guide](docs/scanner.md) for scan semantics and
reproducible clean, EICAR and limit fixtures. Unit tests and the pinned engine
qualification can run without starting an NS8 VM:

```bash
PYTHONPATH=imageroot/pypkg python3 -m unittest discover -s tests -p 'test_*.py' -v
PYTHONPATH=imageroot/pypkg python3 tests/engine_smoke.py --offline
PYTHONPATH=imageroot/pypkg python3 tests/engine_smoke.py
```

The last command requires outbound access to the official FreshClam service;
the offline mode uses a harmless signature and test-only freshness metadata.
Neither offline fixtures nor the test gateway are installed in NS8.
