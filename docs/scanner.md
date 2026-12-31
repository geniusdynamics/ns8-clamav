# Scanner API and integration fixture

The service record is `module/<id>/srv/tcp/clamav-scan`:
`module_uuid`, `node`, `host`, `port`, `version=1`, `scheme=https`,
`tls_name`, `path=/v1/scan`, `auth=bearer`, and decimal `max_bytes`.
Configure and remove replace or delete the record atomically with the
`service-clamav-scan-changed` event carrying `key`, `module_id`, `module_uuid`.
Consumers pin the UUID, verify the record and TLS identity against cluster
inventory, and use the same mesh address whether local or remote. No
credential is carried in a record or event.

Only `POST /v1/scan` is allowed. Send the complete uncompressed message with
`Content-Type: application/octet-stream` and `Authorization: Bearer <token>`.
Fixed-length and ordinary chunked bodies are supported. The gateway compares
the credential before it consumes a body and bounds connections, in-flight
scans and their total duration. Successful JSON is just `{"verdict":"clean"}`
or `{"verdict":"infected"}`. Other outcomes include `401` unauthorized, `413`
oversize (including ClamAV's INSTREAM quota), `422` incomplete or scan
limit, `429` busy, and `503` unavailable or a generic daemon error. A caller
already transmitting an oversized or unauthorized body without
`Expect: 100-continue` may see an early connection close. Never interpret
that or any other transport failure as a verdict.

Default max body size is 10 MiB. Keep the MTA's limit below the smallest
required scanner limit, and budget for both AV and spam within the MTA's
deadline. Acceptance by the HTTP size filter does not guarantee an engine
verdict within the deadline. ClamAV's archive expansion, recursion and scan
time are bounded; known encrypted, broken and limit alerts defer. A clean
verdict means the pinned engine returned its `OK` result under its configured
policy. It is not a claim that every format or engine-internal skip is
detectable; do not use this service as a substitute for attachment admission
policy.

## Combined integration

1. In the isolated cluster, configure the provider and grant the chosen
   Rspamd module ID and UUID as described in the README. Configure the AV
   UUID and the matching bearer in Rspamd; establish TLS trust inside the
   actual consumer runtime. Start with AV required and a size budget that
   leaves time for Rspamd.
2. Generate known test messages from this checkout:

   ```bash
   python3 tests/fixtures.py clean > clean.eml
   python3 tests/fixtures.py eicar > eicar.eml
   python3 tests/fixtures.py expansion > expansion.eml
   ```

3. From the intended client runtime, first verify direct HTTPS with the
   test CA and protected token file, then submit the same raw messages
   through Rspamd and the guarded mail routes:

   ```bash
   url=https://clamav.mesh.example.org:20001/v1/scan
   (printf 'Authorization: Bearer '; cat consumer.token; printf '\n') |
     curl --silent --show-error --cacert ca.pem --header @- \
       --header 'Content-Type: application/octet-stream' \
       --data-binary @clean.eml "$url"
   ```

   Replace the example URL with the actual discovery endpoint. Repeat with
   EICAR and expansion fixtures, with an invalid token, after rotation,
   and after stopping the AV engine. The combined test should verify malware
   rejection and temporary deferral on incomplete or unavailable scans.

## Runtime isolation

The Python gateway runs as the NS8 module user. `clamd` is a separate
rootless process in a container with no network. Both active definitions
and the daemon socket are on dedicated bind mounts under module state;
the socket mode is `0600`. FreshClam has outbound network for updates only.
The HTTPS socket binds the advertised WireGuard IP and accepts only
in-mesh peers. `export-metrics` reads local snapshots for readiness,
definition age, bounded outcome counts and scan duration, with no
consumer identity or message data.
