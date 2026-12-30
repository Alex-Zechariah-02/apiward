# Settings reference

The JSON settings file that `apiward run --config <file>` reads. Upstream TLS profiles, connection reuse and address rules are in [policy.md](policy.md), "Upstreams"; capacity limits in "Capacity limits". Back to the [README](../README.md).

## The file

- The settings file must be a regular file, directly or through links, not a device or directory; it is checked before it is opened and again once open.
- A file must set `"version": 1`, `gateway.database`, `gateway.audit_log`, `gateway.admin_listen`, `data.listen`, `gateway.jwt.issuer`, `gateway.jwt.audience` and 1 to 64 `gateway.jwt.keys`, each with its `public_key_file`.
- `${NAME}` in any string value is replaced with the environment variable `NAME` (letters, digits and `_`), as in Docker Compose: `"audit_log": "${APIWARD_STATE}/audit.log"`. An unset variable or a `${` that starts no such reference stops the start, naming the setting; `$${` writes a literal `${`.
- `POST /admin/keys/reload` reads the file again with the same checks and applies only `gateway.jwt`, `upstream.allow_public_addresses`, `upstream.tls_profiles`, `upstream.tls_session_lifetime`, `upstream.identity_key` and `upstream.retiring_identity_key`; without `upstream.identity_key` the key stays the one beside the database in use, also when `gateway.database` changed. Other settings that changed are not applied: the answer's `warnings` and the log line `keys reloaded with settings left for a restart` name them. A file that fails a check, or a reloadable setting that is invalid, is still refused (`422 keys_invalid`).
- The settings file, the token verification keys, the identity key and the TLS files may be symbolic links (a Kubernetes ConfigMap or Secret mount): links are followed and the target must be a regular file with the mode required for it. The settings file must not be writable by the group or others and must belong to the gateway's user or root, since it names the database, the audit log and the trusted keys. The database, the audit log and the lock never follow a link.
- `apiward health` reads the settings file alone; `apiward jwks` also reads the identity key. Neither reads the token keys or TLS profile files.

## Start log

- The `listening` line names the data, admin and metrics addresses, the data listener's transport (`http` or `https`) and whether HTTP/2 is on; the `identity assertion` line names the key ID an upstream's key set must hold.
- Each setting that weakens protection is named in a warning: `data.listen` off loopback without `data.tls`, `data.listen_all_interfaces` in use, `gateway.metrics_listen_any` in use, `gateway.health_listen_any` in use, `upstream.allow_public_addresses`, `upstream.unsigned_identity`, `gateway.audit_when_full` (either value), `gateway.admin_profiling`, reads added to `gateway.audit_ignore_reads` and a `data.trusted_proxies` entry that covers every address (`0.0.0.0/0` or `::/0`).
- Every diagnostic, of the gateway and of the operator commands, is one JSON line on standard error; after a command-line error the usage text follows as it is.

## Data listener

### HTTPS

- Without certificate files the data listener serves plain HTTP. Who can read the network then reads every token, request and answer, and can change them. Leave it so only on loopback or behind a proxy on the same host that ends HTTPS.
- The data listener serves HTTPS when the settings name certificate files: `"data": {"tls": {"files": {"certificate_file": "/etc/apiward/tls/api.crt", "key_file": "/etc/apiward/tls/api.key"}}}` (absolute paths; chain leaf first; the key as for TLS profiles; the certificate valid when loaded).

### Overload limits

- Overload is bounded on the data listener: at most `data.max_connections` open connections (16 to 65,536, default 1,024; one more is accepted and closed at once, counted in `gateway_connections_refused_total`) and `data.max_in_flight` requests inside enforcement (1 to 65,536, default 1,024, as Envoy's per-upstream request limit; one more is answered `503 overloaded` with `Retry-After: 1` before any token check, and recorded at `INGRESS`).
- `upstream.max_in_flight_per_upstream` (1 to `data.max_in_flight`, default three quarters of it: 768) bounds the requests in flight to one upstream, so one slow API cannot take every place; one more is answered `503 upstream_busy` with `Retry-After: 1` before admission and recorded at `AUDIT` with reason `upstream_busy` (Envoy's per-cluster circuit breaker, HAProxy's per-server `maxconn`).
- `upstream.eject_after` (0 to 1,000, default 5; 0 turns it off): after that many connection failures in a row to one upstream (its scheme, address and TLS profile), requests to it are answered `503 upstream_unavailable` at once, recorded with reason `upstream_ejected`. After 1 s one request tries the upstream again; if that one cannot connect either, the wait doubles, up to 30 s (Envoy's outlier detection).
- `data.max_connections_per_address` (0 to `data.max_connections`, default 0: off) bounds one client address's open connections; one more is accepted and closed at once, as at `data.max_connections` (nginx `limit_conn`). Behind a proxy every client shares the proxy's address, so leave it off there (the start log warns when set with `data.trusted_proxies`).
- At most 10,000 accounts and 1,024 address ranges can be blocked; one more is refused `LIMIT_EXCEEDED`. `GET /admin/limits` reports both.
- Each request in flight holds about 140 KiB, so the default bounds overload memory to about 140 MiB (reached only when about a thousand requests wait at once, for example behind a stalled upstream); on a host with little memory lower `data.max_in_flight` and `upstream.max_idle_per_upstream` together. With 256 a one-core host refused requests from about 90 % CPU; with 1,024 only past its CPU limit.
- A request body is read completely before the request takes an in-flight place, so a slow upload holds only its own connection: at most `data.max_body_bytes` (default 16 KiB, up to 1 MiB; a larger body is answered `413` at `INGRESS`) within `data.read_timeout`.
- `data.max_header_bytes` (8 KiB to 1 MiB, default 16 KiB) bounds the size of a request's headers on the data listener.
- A refusal of an HTTP/1 request whose body was not read closes the connection after it: the gateway first sends the refusal, then discards the rest of the body for at most 500 ms, so a client still sending reads the refusal instead of a reset (net/http waits 500 ms, Envoy 1 s, nginx `lingering_close`).
- The 16 KiB default is four times the largest Fetch request body; nginx defaults to 1 MiB, Kong and Traefik set no ceiling. Raise it only for APIs whose bodies need it.
- A connection reads one request body at a time, also across its HTTP/2 streams; another upload on the same connection waits its turn.
- A body already read is held until its request ends, so one HTTP/2 connection can hold a body for each of its requests in flight.
- Worst-case request-body bytes are therefore (`data.max_connections` + `data.max_in_flight`) × `data.max_body_bytes` (buffers grow as payload bytes arrive, never reserved from `Content-Length` alone): 32 MiB at the defaults, 2 GiB with 1,024 of each and the 1 MiB maximum. With `data.http2` off a connection holds one body at most, and `data.max_connections` × `data.max_body_bytes` is the bound. Lower both limits on a small host before raising the body ceiling.
- A response passes to the client as it arrives: the gateway flushes it at least every 100 ms (headers included), and event streams and responses without a length at once.

### Client addresses behind a proxy

- `data.trusted_proxies` lists the load balancers or proxies in front of the gateway, as IP addresses or CIDR prefixes (up to 64; empty by default); an IPv4-mapped prefix such as `::ffff:192.0.2.0/120` is read as the IPv4 prefix it names.
- Only a request whose connection comes from one of them may name its client in `X-Forwarded-For`: the gateway reads the field from the right, skips every trusted proxy, and takes the first other address.
- When every entry is a trusted proxy, the leftmost entry is the client; an entry that is not an IP address stops the reading, and the address read before it is used.
- That client address is used for blocked addresses, `allow_addresses`, address rate keys and the security log. When the peer is a trusted proxy, upstreams receive the validated `X-Forwarded-For` chain with the direct peer appended; from an untrusted peer, client-sent `X-Forwarded-For` headers stay stripped and upstreams receive only the direct peer.
- Without the setting, a client's `X-Forwarded-For` is never trusted.
- `data.ipv6_rate_prefix` (48 to 128, default 64): a rate limit keyed by client address counts the IPv6 clients of one such prefix together, since one subscriber usually holds a whole /64.

### Protocols

- A request target may be in absolute form (`GET http://shop.example.com/orders`): the host comes from the target and `Host` is ignored (RFC 9112 section 3.2.2). A target with credentials or a scheme other than `http` or `https` is refused `400`.
- `Upgrade` is ignored, and not forwarded, in an HTTP/1.0 request; in HTTP/1.1 it is refused `400`.
- `Expect: 100-continue` is answered by the gateway, which reads the whole body before forwarding, and is not forwarded (RFC 9110 section 10.1.1).
- `OPTIONS` with `Max-Forwards: 0` is answered by the gateway itself (`204`, `Allow` naming the target's methods) after the route's admission checks pass; a larger value is lowered by one before forwarding, and a value that is not one number is refused `400` (RFC 9110 section 7.6.2).

- HTTP/2 protocol errors (malformed frames, flow-control or stream errors) are counted in `gateway_http2_errors_total`.
- It speaks TLS 1.2 or later with HTTP/2 and HTTP/1.1 chosen by ALPN (`"http2": false` under `data` keeps HTTP/1.1 only; at most 100 concurrent streams and 64 KiB of buffered request body per connection), and upstreams then receive `X-Forwarded-Proto: https` and `Via: 2 gateway` for HTTP/2 requests; upstream connections stay HTTP/1.1.
- HTTP/2 costs CPU: with the Fetch mix it used about 14 % more gateway CPU per request than HTTP/1.1, and a flood of refused requests about twice as much over the same connections; the cost is inside Go's HTTP/2 server, so HTTP/2 stays on by default. Turn it off on a CPU-bound gateway whose clients all speak HTTP/1.1.
- A plain-HTTP data listener serves HTTP/1 only.

### Timeouts

- `data.read_header_timeout` (default 5 s), `data.read_timeout` (10 s), `data.write_timeout` (30 s) and `data.idle_timeout` (5 minutes) each accept 1 s to 10 minutes.
- `upstream.dial_timeout` (default 2 s), `upstream.response_header_timeout` (5 s) and `upstream.read_idle_timeout` (5 s) each accept 1 s to 5 minutes.
- The defaults are stricter than Traefik's (60 s), Caddy's (1 minute) and Envoy's (none): a slow or stalled client is dropped early, which matters most on a small host.
- A response still being sent when `data.write_timeout` ends is cut off: raise it for long downloads or event streams.
- After an unclean stop, the gateway looks for admissions without an outcome in the longest time a request can live before the stop: `data.read_header_timeout` + `data.write_timeout` + `upstream.dial_timeout` + twice `upstream.response_header_timeout` + `upstream.read_idle_timeout` (52 s with the defaults). An upstream that takes a request body in many slow parts can make a request live longer, because each part has its own `upstream.response_header_timeout`: after an unclean stop such an admission can stay without an outcome record.
- An embedded gateway whose host server has no write timeout has no longest request: the same window applies, and an admission older than it gets no `request.outcome_unknown` record.

### Certificate reload

- The files are read again on `SIGHUP` and with every `POST /admin/keys/reload`; a reload writes `tls.reloaded` with the new certificate's expiry, one that fails keeps the current certificate and writes a `tls.reload_failed` record, and a certificate within 14 days of expiry writes `tls.certificate_expiring` once a day.
- Automatic certificates (ACME) are not built in: renew the files with a tool such as certbot and reload.

### HTTP redirect

- `"redirect_http": {"listen": "0.0.0.0:80", "origin": "https://api.example.com"}` under `data` adds a plain HTTP listener that answers every request with `308` to that origin plus the request's path and query; it never forwards, reads no body and counts its redirects in `gateway_redirects_total`.
- It uses the data listener's `read_header_timeout`, `write_timeout` and header limit, answers `400` to a target that is not a path (such as `OPTIONS *`), and keeps at most `data.max_connections` open connections.

### Listen addresses

- A listen address of `0.0.0.0` or `[::]` (every interface) is refused unless `"listen_all_interfaces": true` is set under `data`; the metrics listener leaves loopback only with `"metrics_listen_any": true` under `gateway`.
- `gateway.metrics_listen` (default `127.0.0.1:9450`) is the address of the metrics listener.
- `gateway.health_listen` (optional, unset by default) binds a listener that serves `GET /livez` and `GET /readyz` alone, so a load balancer can read readiness without `/metrics` reaching its network; it leaves loopback only with `"health_listen_any": true`. The metrics listener keeps serving both. The `health` command probes it when it is set.
- No two listeners may share an address and port; `0.0.0.0` covers every IPv4 address and `[::]` every address, so a listener on either conflicts with one on the same port.
- The admin listener always stays on loopback: reach it through an SSH tunnel.
- The admin, metrics and health listeners each keep at most 64 open connections, and the redirect listener `data.max_connections`; one more is closed at once and counted in `gateway_listener_connections_refused_total{listener="admin"|"metrics"|"health"|"redirect"}`.
- If the metrics or redirect listener fails, only that listener stops (logged as `listener stopped`); the data plane keeps serving, and health checks against a stopped metrics listener fail. A data listener failure stops the gateway.

### Health endpoints

- The metrics listener also answers `GET /livez` (`200 ok` while the process serves) and `GET /readyz` (`200 ok` only in normal mode with a published policy within its deadline, when the security log has not failed and the certificate, if any, is valid; else `503 unavailable`); `apiward health --config <file>` asks `/readyz` and exits 0 only when ready.
- A stop of `apiward run` first answers `/readyz` `503` for `gateway.shutdown_delay` (0 s to 1 minute, default 0 s) while every listener still serves, then waits at most `gateway.shutdown_grace` (1 s to 10 minutes, default 5 s) for requests in progress. When the listeners are done, or that wait has ended, the stop has 5 s for the rest: a request that is still running, the last security log records, the permission use and the database. When that wait begins, a connection that has not yet sent a whole request header is closed at once: no request on it is in progress. An embedded gateway uses neither: the context that its host passes to `Stop` bounds that call's wait, and the stop itself goes on until every request has ended ([embedding.md](embedding.md)).
- `apiward run` exits with status `0` after a complete stop. Status `3` (logged as `stop incomplete`) means that a step failed or did not end in time: the message names the step, the number of requests and tasks still running and the records not saved, and the next start looks for requests without an outcome. A second signal ends the stop at once with status `2`. From the first signal on, the gateway does not wait for its stderr, so log lines are lost when nobody reads it. Status `1` means that the gateway did not start, that its data listener failed, or that it met a security log that it can never open ([logs.md](logs.md#when-the-log-cannot-open)).
- The security log's own messages (a full disk, an archive folder that is away) never wait for stderr. At most 64 of them are held: `lines_dropped` on a line counts the ones lost before it, and `security log message repeated` counts equal ones in a row.
- Health and metrics share one listener, so moving it off loopback publishes `/metrics` too, without authentication or TLS, as Envoy's admin port, a Traefik entry point with metrics and Caddy's admin endpoint do. Allow only the scraper and the load balancer by firewall; the start log warns.

## Identity assertion for upstreams

### What is signed

- Upstreams can verify that a request passed the gateway; the gateway signs by default.
- The key is `upstream.identity_key`, or `identity.pem` beside `gateway.database` when that setting is absent: an Ed25519 or ECDSA P-256 private key as one PKCS #8 `PRIVATE KEY` PEM block, readable only by its owner. The key's type fixes the algorithm: Ed25519 signs `EdDSA` (RFC 8037), P-256 signs `ES256`.
- `upstream.retiring_identity_key` (optional, absolute path) names a second PEM `PUBLIC KEY` (Ed25519 or ECDSA P-256) published in `GET /.well-known/apiward/jwks.json` and `apiward jwks` during a rotation and never used to sign. Both `upstream.identity_key` and `upstream.retiring_identity_key` reload live on `POST /admin/keys/reload`.
- `apiward install` creates an Ed25519 key when the file is missing and keeps a key already there; `openssl genpkey -algorithm ED25519` makes one by hand. A deployment with a P-256 key keeps signing `ES256` until the key is replaced; give the upstreams a key set with both keys first.
- `install` refuses an existing database before it writes any key. An installed deployment whose key file is lost needs that file restored: a new key has a new key ID, which its upstreams do not trust.
- Without the key file the gateway refuses to start, naming the file.
- `"upstream": {"unsigned_identity": true}` turns signing off: upstreams then receive only the plain headers, and the start log says so. It cannot be combined with `identity_key` or `retiring_identity_key`.
- Signed or not, an upstream must accept requests only from the gateway (client certificates or a firewall), as NIST SP 800-207 requires of a policy enforcement point.
- Every forwarded request carries `X-Gateway-Assertion`: a JWT signed with `EdDSA` or `ES256` (by the key's type), with `iss` `apiward`, `aud` the API's ID, `sub` and `roles` as in `X-Gateway-Subject` and `X-Gateway-Roles` (both absent on a public operation), `method` and `path` the request's method and its path as the upstream receives it (after the API's forward rule, decoded, without the query), `jti` the request ID, `iat`, and `exp` 30 seconds later.
- Its `kid` is the key's RFC 7638 thumbprint.

### Public key

- The public key is a JSON Web Key Set at `GET /.well-known/apiward/jwks.json` on the admin listener (no session needed), and `apiward jwks --config <file>` prints the same set without a running gateway, for the file an upstream on another host reads.

### What an upstream must check

- An upstream should require exactly one assertion, verify it with that key set, taking the algorithm from the key the `kid` names (`EdDSA` for an `OKP` Ed25519 key, `ES256` for a P-256 key) and refusing a token whose `alg` differs (RFC 8725 section 3.1), require its own API ID as `aud`, require `method` and `path` to equal the method and decoded path of the request it arrived on, refuse an expired one allowing a few seconds of clock difference, and take the account from the assertion, not the plain headers.
- An assertion is not bound to the query or the body, so whoever can read the connection to an upstream could repeat the same method and path there, with a query and body of their choice, until it expires: use TLS to upstreams on other hosts, or have the upstream remember each `jti` until its `exp` and refuse a second use.
- The gateway sends one `jti` twice in one case only: a `GET`, `HEAD` or `OPTIONS` without a body that failed on a reused connection before any response byte is sent once more with the same assertion. An upstream that refuses a second use should accept one repeat of such a request with the same method and path, or some of these requests fail.
- An upstream must take the method, the path and the client address of a request from the request line and from the headers that the gateway writes, never from a header such as `X-HTTP-Method-Override`, `X-Original-URL`, `X-Rewrite-URL` or `X-Real-IP`: the gateway passes such headers of the client on unchanged.
- A client's own `X-Gateway-Assertion` is removed like every `X-Gateway-` header.

### Replacing the key

- To replace the key, follow [keys.md](keys.md), "Replacing keys": a keys reload applies the new key without a restart. Keep the old public key for the security logs it signed.

## Profiling

- `gateway.admin_profiling` (default `false`) serves runtime profiles of the running gateway at `GET /admin/profiles/{name}` on the Admin API listener, for an administrator who holds all four permissions. While it is off the path answers `404`.
- Turn it on to find where time or memory goes, and off again afterwards; each change needs a restart. How to fetch and read a profile, what it shows and what it costs: [monitoring.md](monitoring.md#profiles).

## Dashboard files

- A build without the tag needs no Node.js and serves no Dashboard unless `gateway.admin_ui` names a directory of built files.
- When `admin_ui` is set it is used instead of the embedded build; the start log line `dashboard files` names the source (`directory`, `embedded` or `none`).
- Either way the Dashboard is served only on the Admin API listener.
- An administrator session ends after `gateway.admin_idle_timeout` without a request (default `15m`) and at the latest `gateway.admin_session_lifetime` after sign-in (default `8h`); each accepts `1s` to `24h`.
- One administrator holds at most `gateway.admin_sessions` sessions (default `8`, `1` to `64`); a further sign-in ends that administrator's oldest session. A sign-in in a browser that already has a session ends that session, whoever held it. A new password ends every session of that administrator. The security log records each of these ends as `admin.session_ended` ([logs.md](logs.md#administrator-records)).
- At most 1,024 sessions are live at once across all administrators, a memory bound; one more sign-in is answered `503 session_limit`. Sessions are kept in memory, so a restart ends them all.
- A directory is read so that no name or link in it leads to a file outside it.
- The page is never stored (`Cache-Control: no-store`); the files under `assets/` are cached by the browser for a year (their names change with their content) and the build's gzip copies of the scripts and style sheets are sent as they are, or inflated while they are sent for a client that does not accept gzip. A weight that is not a valid `q` value refuses its encoding.

- `upstream.idle_conn_timeout` (default 30 s) must stay below each upstream server's own idle timeout, so the gateway, not the upstream, closes an idle connection; otherwise a request written just as the upstream closes the connection fails (only a `GET`, `HEAD` or `OPTIONS` without a body is sent again, once, on a new connection).

## Security log

- A forwarded request has two records with one `request_id`: `request.admitted`, written before forwarding, holds the result of every stage; `request.forwarded`, written after the response, holds the outcome without repeating them (envelope `schema` 9).
- The log is the file `gateway.audit_log` plus rotated files named by the UTC time they were rotated (`audit-2026-11-19T08-22-33.123.log` for `audit.log`), so names never repeat; a file rotates at `gateway.audit_max_bytes` (4 KiB to 1 GiB, default 64 MiB).
- The `gateway.audit_log` file name must not end with `.gz`, `.evicted`, `.evict`, `.reserve`, `.lock`, `.archive` or `.tmp`, must not be `.apiward-archive` or `.fetch-archive`, and must not match a rotated file name; such a name stops the start.
- One process owns each security log through `<audit_log>.lock` (acquired after `<database>.lock` and released in reverse order, also by operator commands). Starting while another process holds `<audit_log>.lock` stops with exit status `1` (`security log <path> is held by another process`); an unsafe location, link, hard link or unsupported lock also stops with exit status `1`.
- A missing log folder, a missing permission or a disk error does not stop the start. The gateway runs, refuses protected requests with `503` and tries to open the log once a second until it opens: [logs.md](logs.md#when-the-log-cannot-open) says what you see and what to do. So a wrong folder in `gateway.audit_log` shows at `/readyz` and in the gateway's output, not as a failed start. The start itself waits at most `gateway.audit_timeout` for its own records on a slow disk; the metrics and health listeners answer meanwhile.
- After each rotation a background task compresses the rotated file (gzip, `.log.gz`) into the archive folder, records `audit.archived` and only then deletes the original. A file stays in the log folder while the archive holds a different one of its name, with or without `.gz`. It never runs on the request path. The gateway deletes an original only when its copy is proven, and copies nothing while the original cannot be deleted, so a file that another program holds is archived once that ends. A damaged compressed copy is made and recorded again. With `gateway.audit_compress` `false` a damaged copy stays in the archive and its original in the log folder. A file that is damaged, cannot be read or finds a different file at its name stays in the log folder and replaces nothing: the log names it and says what to do. It is tried again after 10 s, then after twice the last wait, at most 10 minutes. The files after it are archived meanwhile. Searches read the whole archived copy of a damaged file when the headers of the two compressed files prove the copy. When the damaged file's header cannot be read, the archived file may differ: searches read it, name the damaged file in `files_missing` and are not `complete` ([logs.md](logs.md)). A crash can leave an unfinished copy `<file>.<number>.tmp`; the next copy of that file deletes it. `gzip -dc` reads an archived file.
- `gateway.audit_archive` (absolute path, default `archive` beside `audit_log`) may be on another disk; `gateway.audit_archive_max_bytes` (64 MiB to 16 TiB, default 10 GiB) bounds it by size only, with no age limit; `gateway.audit_compress` (default `true`) set `false` moves files uncompressed.
- `gateway.audit_max_files` (2 to 1,000) × `gateway.audit_max_bytes` (default 8 × 64 MiB) bounds the log folder: the active file plus rotated files not yet archived. At 1 GiB a file takes ordinary records up to 128 KiB below that size: the rest is for the records of archived files. The limits page and the metrics show this smaller bound.
- `gateway.audit_when_full` (default `"evict_oldest"`): when the archive or the log folder exceeds its bound, the oldest file is deleted after an `audit.evicted` record of it (name, size, SHA-256, first and last record times) is saved. `"refuse"` deletes nothing: archiving stops at the archive's bound, the log folder fills, and the gateway then answers every request it would forward `503 gateway_unavailable` until files are moved away or the archive has room again. While the log is full, the active file can pass its size by at most 64 KiB for the records of archived files since the last start, and after an unclean stop by one record for each request that was open. A file also passes a small size by the one batch of up to 128 records that began it and by the record that repairs its cut last line, and keeps its size after `gateway.audit_max_bytes` is lowered. A file that would pass 1 GiB this way is closed first, so the folder can then hold one file more until the archive takes it. A value set in the configuration file is named in a warning at start; the default is not.
- Disk pressure: every 10 s the gateway reads the free space of the log and archive disks; below `gateway.audit_min_free_percent` (1 to 50, default 10) it evicts the oldest files on that disk early, each recorded first, until there is room again (refuse mode alerts only).
- Reserve: `gateway.audit_reserve_bytes` (1 MiB to 1 GiB, default 64 MiB) is split between `<file>.reserve` (general writes) and `<file>.evict.reserve` (used only to write `audit.evicted` records while admissions are refused for want of space). The eviction file takes half of the budget, at most 1 MiB, and the general file takes the rest. Both are filled and synced at start and remade once the disk has room; an operator command that finds the disk full uses the general file too, and the next start remakes it; `gateway_audit_reserve_bytes` reports their sum.
- If the archive folder fails (full, missing, unmounted, no permission), files are compressed in the log folder instead, the oldest evicted there, alert A3 is raised, and the files move to the archive once it works again. A folder that takes small files and no copy fails too: the copies of two files in a row fail, or one finds no space. It works again when a copy does.
- The gateway knows its archive folder by a random ID in the file `.apiward-archive` there, which the file `<audit_log>.archive` in the log folder repeats with the folder's path. While the two differ or the first is missing, the archive is away: the gateway stores, evicts and deletes nothing in that folder and `gateway_audit_archive_ok` is 0. So the empty mount point of a disconnected disk is never taken for the archive. Two gateways that begin to use one folder at the same moment share the ID that was written first. A crash in that moment can leave a file `.apiward-archive.<number>.tmp`; the next gateway that begins to use the folder deletes it.
- To use a new disk or an empty folder at the same path, stop the gateway, connect the disk, delete `<audit_log>.archive` and start the gateway: it then uses the folder at the path as its archive. A changed `gateway.audit_archive` needs no deletion. While the log's disk is full, a log that has no `<audit_log>.archive` yet cannot begin to use an archive: free a few KB there first.
- When you copy an archive to another disk, copy `.apiward-archive` with it: a plain `*` leaves it out. An archive copied with its file needs no other step.
- Have the archive's disk connected at the first start with a new archive path, and at the first start after an upgrade from a version without these files: the gateway uses the folder that it finds then.
- `gateway.audit_archive` must not be `<audit_log>.archive` or a folder below it; on Windows the letter case makes no difference.
- Sizing (measured, 750 requests/s with refusals, WSL 2): the gateway writes about 0.92 MiB/s (about 1.2 kB per request); a 64 MiB file compresses to about 6 MiB (ratio 10.6) in about 0.43 s of one core, so the default 10 GiB archive holds about 1,700 files, about 33 hours at that rate. Archive size = hours × 3,600 × requests/s × 1.2 kB ÷ 10.6.
- `gateway.audit_client_address` (default `"full"`) decides how client addresses are recorded: `"full"`, `"prefix"` (IPv4 /24, IPv6 /48; a value that is not an IP address is left out of the record) or `"hash"` (`hmac:` and 32 hex digits, HMAC-SHA-256 with the key in `gateway.audit_address_key`, an absolute path to a file of at least 32 bytes readable only by its owner). Only the record changes: rate limits and blocked addresses still use the whole address, and accounts are never masked. A masked address weakens forensics, so it stays off unless privacy rules ask for it.
- `gateway_audit_bytes` and `gateway_audit_budget_bytes` show the log folder against its bound; `gateway_audit_archive_bytes`, `gateway_audit_archive_budget_bytes`, `gateway_audit_archive_ok`, `gateway_audit_pending_files`, `gateway_audit_free_bytes{disk="log"|"archive"}`, `gateway_audit_reserve_bytes` and `gateway_audit_pressure_evictions_total` show the archive and the disks; while the log refuses records `/readyz` answers `503`.
- Alert A3 also reports an archive folder that cannot be written (critical), a disk below its free-space threshold (medium) or below the reserve (critical), and more than two rotated files waiting to be archived (medium).
- A write refused because the file system has no space (`ENOSPC`, or `EDQUOT` for a quota) is tried again without zero bytes ahead of it, and then once more with the space of the reserve. When that fails too, the gateway answers `503 gateway_unavailable` instead of forwarding, retries once a second, and resumes once a write and its sync succeed, recording `audit.recovered` with reason `storage_space`.
- A failed sync or any other write error replaces the active file without a restart: the batch is refused, the suspect file is kept as a rotated file, a new file starts under a new run ID, and `audit.recovered` (reason `sync_failed`) names the suspect file and the end of its last synced batch, with the lost records counted. After a failed sync the system may have dropped written data, so nothing later in that file proves durable (the reason PostgreSQL stops on a failed `fsync`). The gateway refuses requests only while no new file can be written, retried once a second; `gateway_audit_sync_recoveries_total` counts the replacements.
- `gateway_audit_save_seconds` is how long each request waited for its admission record to be saved; `gateway_audit_slow_saves_total` counts waits over 100 ms, logged at most once a minute. A save that takes longer than `gateway.audit_timeout` (100 ms to 30 s, default 2 s) refuses the request. While the oldest waiting record has had no progress for that long, for example because the disk blocks, new protected requests are refused at once.
- A change the database could not complete is recorded as `transition.failed` (reason `STORE_ERROR`) and counted in `gateway_control_store_failures_total`.
- Every authenticated Admin API read writes an `admin.read` record (also the read-only `POST` requests: access check, impact preview, temporary rule check), except successful `GET` reads of the paths in `gateway.audit_ignore_reads` (default `["/admin/status", "/admin/traffic", "/admin/events"]`, the reads the Dashboard repeats every second; at most 32 paths, each beginning with `/admin/`; `[]` records every read). The list never leaves out a refused read or a change. Paths added beyond the default are named in a warning at start. Every record kind: [logs.md](logs.md).
- A search lists a rotated file as missing when the first record of the next file (`audit.rotated`, or `audit.recovered` in a file that replaced one) names it and neither folder holds it (plain or compressed); the oldest file's predecessor is not checked, and a file evicted while older files remained leaves an empty `<name>.evicted` marker so it is not listed.
- Files named `<name>.1`, `<name>.2` by earlier versions, and uncompressed rotated files an earlier version left, are compressed and archived at start, oldest first.
- `gateway.audit_sync_window` (0 to 10 ms, default 0) lets the writer gather more records for one sync when more than one is waiting; every acknowledgement still waits for the sync that covers its record.
- On Linux the gateway fills the active file with zero bytes 1 MiB ahead of its records and writes the records in place, so each sync (`fdatasync`) flushes only data; on ext4 this cut the time to make one record durable by more than half (median 2.3 ms to 0.95 ms).
- `gateway.audit_prefill` (default `true`) turns the fill off: set `false` on copy-on-write or memory file systems (btrfs, ZFS, tmpfs), where it saves nothing and writes every byte twice; the log then appends and syncs with `fsync`. Other systems always append.
- While the gateway runs, or after it stops abruptly, the active file ends in up to 1 MiB of zero bytes: its records end at the first zero byte after the last line break. Tools that follow the file size (`tail -f`, `wc -c`, log shippers) see the zeros; read rotated files, or stop at the first zero byte. The gateway removes the zeros at rotation, at a clean stop and at its next start; rotated files are always plain JSON lines.
- On one CPU a 2 ms window lowered the 95th-percentile latency at the gateway's saturation rate but raised it at two thirds of that rate, so it is off by default: enable it only on a gateway that runs near saturation, after measuring.

## Operator commands

- The database keeps the newest `gateway.history_keep` policy versions (100 to 100,000, default 1,000). Publishing a version deletes, in the same transaction, the versions older than those and the history only they need: their trials, finished temporary rules, drafts and recorded changes. One publish deletes at most 50 versions and 50 changes that made no version, the oldest that may go, so after a much lower limit the next publishes delete the rest. A row in use is never deleted: the policy in force, a trial's undo target, the base of an active temporary rule, a change whose security-log record is not yet written.
- At most 100 unused drafts (staged or withdrawn, never tried) are kept: staging another deletes the oldest unused one and its recorded changes, once their security-log records are written.
- After a blocked-list change the newest `gateway.history_keep` changes that published no version are kept with their recorded answers; older ones whose security-log records are written are deleted, at most 50 for each change.
- A deleted version can no longer be rolled back to or restored, History no longer lists it, and a request key from a deleted change is decided as a new request. The security log files remain the full record of every change.
- `apiward audit verify --jwks <key set file> <files…>` checks the security log's chain and signed checkpoints: give the files oldest first: the archive's files, then the log folder's rotated files, each sorted by name, the active file last (`.log.gz` files are read directly). It prints its report as JSON, with `anchored_files` naming rotated files where a run was anchored at its first signed checkpoint and `missing_files` naming files the next file's rotation record names that were neither given nor evicted under a verified checkpoint, and exits 0 only when nothing was found altered or missing; every run verified with keys needs at least one verifiable checkpoint (a run that has not yet written a checkpoint or ended without a clean stop reports that problem), a run starting mid-file-set without a verifiable checkpoint reports one problem while still checking later records, and a compressed file whose content does not match the SHA-256 in its header is reported as altered; one whose header states a size above 1 GiB (the largest `gateway.audit_max_bytes`), a negative size or no number is reported and not read. It reads no settings file.
- If the audit verification report cannot be written to standard output, the command exits 1 and reports the write failure on standard error.
- `apiward backup` publishes its file and manifest with hard links, so a file never replaces another: the backup folder must be on a file system that supports hard links.
- `apiward backup` with the name of an earlier backup exits 1 once the database has changed since, and each gateway start changes it: give every backup a new name, also in a scheduled job. While nothing has changed, it checks that file against a new snapshot and records it again.
- Restore runs SQLite's full integrity check on the backup and the quick check on the copy it puts in place.
- A path conflict in the settings or a command's files names both settings and both paths.
- Keep the gateway stopped when running local operator commands; a deployment lock prevents two processes from sharing a database.
- Successful operator commands exit 0; refusals and failures exit 1.
- `restore` refuses a live database path whose state cannot be read, rather than treating it as absent.
- Rejected command lines report safe command metadata and argument counts without echoing raw arguments or parser errors that may contain secrets.
- `install` and `enrol` print a one-time secret intentionally: keep that output private. If it cannot be written they exit 1; enrol the administrator again for a new secret.
- A command whose change is made but not confirmed exits 1. Its error starts with what now holds and says whether the security log has the record; the gateway completes what is missing at its next start.
- On Windows, file modes do not establish confidentiality: existing deployment and backup directories need operator-managed DACLs.
- On Windows, the security log's rotations, reserve files, restore's file swaps and the file names that `backup`, `policy import-openapi`, `policy export-openapi` and the identity key's creation publish are written through to disk before the gateway goes on; an archive or compressed copy is flushed after it gets its name. A removed file is on disk only once NTFS writes its log, so after a power cut a security log file already archived or evicted can appear again in its folder.

### After a restore

1. Read the command's output. A restore brings the blocked accounts and blocked addresses back as they were in the backup. The command names the blocks in force that only the replaced database holds, or that the restored one ends earlier: at most 20 of each list, then how many more. It does not carry them over.
2. For the rest, read the tables `blocked_account` and `blocked_address` of the kept database (`<database>.replaced-<time>-<id>`), for example `sqlite3 "file:<kept database>?immutable=1" "SELECT subject, reason FROM blocked_account"`. When there was no database to replace, or it cannot be read, the command says that later blocks are lost: use your own records and the `account.block` and `address.block` records of the security log.
3. Enrol an administrator with `apiward enrol` and start the gateway. It refuses every request until step 5.
4. Compare both blocked lists (`GET /admin/blocked-accounts`, `GET /admin/blocked-addresses`) and block again each entry that must stay blocked: accounts on the Dashboard's Blocking page, address ranges with `PUT /admin/blocked-addresses/{range}`. Blocks lifted after the backup are back in force too.
5. Establish the policy that denies everything, then publish the policy you want.
