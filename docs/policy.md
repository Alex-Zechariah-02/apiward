# Policy reference

The policy document and how it changes. Back to the [README](../README.md).

## Controls and identity

- Each request uses one policy version from start to end.
- When one control rejects a request, it never reaches an API.
- The gateway checks tokens from an outside identity provider and does not issue tokens itself.
- A token's `kid` selects one of the trusted public keys.
- Roles come from verified token claims and are kept only when the captured policy defines them.
- A separate blocked-account list refuses a verified account immediately and survives policy rollback. A request that passed this check before the block still goes to its API.
- Public keys can be reloaded from operator files; an invalid reload keeps the current key set.

## How a request is decided

Every request goes through these checks in this order; the first that refuses answers, and nothing is allowed by default.

| Check | Policy fields | Refusal |
|---|---|---|
| Ingress | none: blocked addresses (Admin API), overload, malformed requests | `403 address_blocked`, `503 overloaded`, `400` |
| Route | `operations[].target`, `.method`, `.when`, then `apis[].allow_addresses` | `404 not_found`, `405 method_not_allowed`, `403 address_not_allowed` |
| Access | `operations[].access`: `allow` or `deny` | `403 forbidden` |
| Token | `operations[].auth`: `required` or `none` (public: no token, no role check) | `401 unauthenticated` |
| Roles | `roles[].id`, `permits[].role` and `.operation`; blocked accounts (Admin API) | `403 account_blocked`, `403 forbidden` |
| Rate | `operations[].rate`: `sliding-window`, key `subject` or `client_address`, `count` 1 to 1,000,000 per `window_seconds` 1 to 86,400 | `429 rate_limited` with `Retry-After` (whole seconds until the next request would be accepted) |
| Body | `operations[].body.max_bytes` (1 to 1 MiB), one `Content-Type: application/json`, no `Content-Encoding` other than `identity` | `400 bad_request`, `413`, `415` |
| Validation | `operations[].headers` and `operations[].body.schema` | `400 bad_request` |
| Record | none: the request record must be written first | `503 gateway_unavailable`, with `Retry-After: 1` when the record was not on disk in time |

- The target that matches most exactly wins (an exact path before the longest `/*` prefix); then only that target's methods count.
- A `/x/*` target matches only paths below `/x/`; `/x` and `/x/` need a target of their own. The gateway logs a `policy warning` line for a `/*` target without its exact path, at start and at each activation.
- Methods match as declared: an operation for `GET` does not answer `HEAD`, which is refused `405` unless the target has a `HEAD` operation (as in Kong and Traefik routes).
- A `/*` target matches paths beneath the prefix, never the prefix itself.
- A path with encoded slashes, backslashes, dot segments or empty segments is refused before routing; it is never normalised.
- Among operations sharing a target and method, the one with the most `when` conditions that hold wins; a header condition holds only for exactly one header with exactly that value.
- Roles come only from a verified token and count only when the policy declares them; a protected request passes when one kept role has a permit for the operation.
- A permit for a public operation, an unknown role or operation, or a duplicate permit is refused when the policy is saved.
- An operation without `body` accepts no request body.
- An operation without `rate` has no limit of its own; the advice of the Dashboard names each public one.
- Temporary rules change permits, rate counts or access of the confirmed policy, which is then compiled again; they are not part of the policy document.
- A policy that admits nothing is the only kind allowed as the first policy and after a restore.

## Request validation

- A body is read only up to `max_bytes`, then checked: one JSON document, valid UTF-8, no repeated member names, at most 16 levels and 4,096 values, or one value for every 8 bytes of `max_bytes` when that is more (131,072 at a `max_bytes` of 1 MiB).
- Each property declared in `properties` is checked against its own schema: type, `enum`, lengths, bounds, items and nested objects.
- `required` checks that a property is present.
- A property not declared is refused only where its object says `"additionalProperties": false`; with `true` it passes unchecked.
- Formats, patterns, constants, references, combinations and conditions are never checked: the schema cannot express them.
- Only declared request headers are checked, each a string; a repeated declared header is refused. `Authorization`, `Host`, `Expect`, hop-by-hop and forwarding headers cannot be declared.
- Query strings, path segments, multipart bodies and responses are never validated.
- A body or header that fails its schema is answered `400 bad_request`; the security log records the reason (`schema_mismatch`, `malformed_json`, `duplicate_member` and others).
- A body number longer than 32 characters, or with an exponent of more than three digits, cannot be compared exactly and is refused with reason `number_not_comparable`.

## JSON Schema subset

- Schemas are JSON Schema 2020-12; nothing is fetched and no reference resolves.
- The root is `"type": "object"`, or `"array"` for a body. Every node states a `type`.
- A policy using any keyword outside the list below is refused with `UNSUPPORTED_FEATURE` and the keyword's path; nothing is silently ignored.

| Keyword | Allowed on | Rule |
|---|---|---|
| `type` | every node | `object`, `array`, `string`, `integer`, `number`, `boolean`, `null`, or a list of them |
| `enum` | every node | 1 to 64 strings, numbers, booleans or `null` |
| `properties` | `object` | at most 64, each a schema |
| `required` | `object` | names declared in `properties` |
| `additionalProperties` | `object` | required on every object; `true` or `false` |
| `minLength`, `maxLength` | `string` | 0 to 1,048,576 |
| `minimum`, `maximum` | `integer`, `number` | numbers, minimum not above maximum |
| `items` | `array` | required on every array; one schema |
| `minItems`, `maxItems` | `array` | 0 to 4,096 |

- A keyword on a type it does not apply to is refused with `INVALID_VALUE`.
- Annotations (`title`, `description`, `default`, `examples`, `$comment`) are refused too, so a typo cannot pass unnoticed.

## Schema versions

- Policy documents use schema version 4 or 5 and contain roles and permits without per-user membership.
- Version 5 adds service addresses on other hosts ("Upstreams" below); a version 4 document is read exactly as before.
- Version 3 policies are refused rather than converted automatically.

## Path rewrite

- An API may rewrite the path its upstream receives with `"forward": {"strip_prefix": "/api", "add_prefix": "/v2"}` (either or both): `/api/orders/7` is forwarded as `/v2/orders/7`, and `/api` as `/v2` (`/` when nothing is left).
- Both prefixes are fixed paths without a trailing `/`, `*`, `%`, `.` or `..` segment, and the strip prefix must lead every target of the API at a segment boundary; otherwise the policy is refused `REWRITE_INVALID`.
- Routing, access, sign-in, roles, rate limits, validation and the security log all use the path the client sent; the rewrite is applied only when the request is forwarded.
- The rewritten path is checked again, and a request whose rewritten path is not canonical is refused `400 path_not_canonical`.
- The security log records `forwarded_path` beside `path` when the two differ.

## Host and header conditions

### Conditions

- An operation may carry host and header conditions with `"when": {"hosts": ["api.example.com", "*.example.com"], "headers": [{"name": "X-Version", "value": "2"}]}`: 1 to 16 lower-case host names (exact, or `*.` followed by a domain, which matches any name ending in that domain, never the domain itself) and 1 to 8 headers with exact values; every condition must hold.
- The request's `Host` is compared without its port and case.
- A header holds only when the request carries it exactly once with that value, and only names a header schema could declare are allowed.

### Which operation is selected

- Several operations may share a target and method: the one with the most conditions that hold is selected, else the one without conditions; when none applies the request is answered `404`.
- Conditions only select an operation, whose own access, sign-in, roles, rate and body rules decide.

### Checks

- The compiler refuses two conditioned operations of equal rank that one request could meet (`TARGET_COLLISION`) and a conditioned operation weaker than the unconditioned one beside it (`CONDITION_WEAKER`): allowed where that one is denied, public where it requires sign-in, a role it does not permit, a missing, differently keyed or looser rate rule, a body it refuses or a larger or different one, a missing or different header schema, or other settings of an extension module. The order of members, and of `required` names in a schema, is not a difference.
- The access checker takes optional `host` and `headers` (an object of names and values) to check such a request; the change preview reports requests to conditioned operations as unknown, since the log keeps neither.

## Browser access (CORS)

### Setting

- An API may let web pages on other sites call it from a browser with `"cors": {"origins": ["https://shop.example.com"], "methods": ["GET", "POST"], "headers": ["Content-Type"], "expose": ["X-Total"], "credentials": false, "max_age_seconds": 600}`: 1 to 32 exact lower-case origins (`scheme://host[:port]`, no path, no default port) or exactly `["*"]`, which is allowed only without credentials on an API whose operations are all public (otherwise `CORS_WILDCARD_NOT_ALLOWED`); methods of the API's own operations; up to 32 request headers and 16 exposed headers; a preflight cache time of 0 to 86400 seconds (600 by default).

### Preflight requests

- The gateway answers a preflight (`OPTIONS` with `Origin` and `Access-Control-Request-Method`) on such an API itself and never forwards it: `204` with the CORS headers when the origin, the method and every requested header are allowed, `204` without them otherwise.
- Preflights are recorded as `request.preflight` events (decision `allowed` or `refused`, code `cors_preflight` or `cors_refused`); refused ones within the client address's refusal budget ([logs.md](logs.md)).
- Preflights are limited per client address on a counter of their own: by the strictest rate rule of the API's public operations, or, on an API whose operations all need a token, by the strictest rate rule of all its operations. An API with neither does not count them.
- The API's address allow list and preflight rate rule apply to every preflight on its paths, also one whose requested method has no operation.

### Responses

- Every answer for the API, refusals included, carries `Access-Control-Allow-Origin` and `Vary: Origin` for an allowed origin; CORS headers from the upstream are replaced.
- Browser access never admits a request: every other check applies unchanged.

## Response headers

An API's `"response_headers": {"hsts": true, "nosniff": true, "frame": "deny", "referrer": "no-referrer", "remove": ["Server"]}` adds `Strict-Transport-Security: max-age=31536000` (only on requests received over TLS), `X-Content-Type-Options: nosniff`, `X-Frame-Options` (`deny` or `sameorigin`) and `Referrer-Policy` (`no-referrer` or `strict-origin-when-cross-origin`) when the upstream did not set them, and removes up to 16 named headers from the upstream's response, trailers included (never the gateway's own headers, `Access-Control-*` or the response framing). The gateway's own headers of a removed name, such as `Retry-After` on a refusal or `Vary: Origin`, stay. Gateway refusals always carry `X-Content-Type-Options: nosniff`.

## Address lists

### Allow list of an API

- An API's `"allow_addresses": ["10.0.0.0/8", "2001:db8::/32"]` (1 to 256 ranges in canonical CIDR form) admits only those client addresses: others are refused `403 address_not_allowed` before any other check of the operation.

### Blocked addresses

- A separate blocked address list in the gateway's database refuses a client address at once, before the policy is consulted, with `403 address_blocked`, and survives policy rollback.
- The Admin API manages it like the blocked accounts: `GET /admin/blocked-addresses`, `PUT /admin/blocked-addresses/{range}` (`{"reason", "expires_at"?}`, an expiry 1 minute to 30 days ahead; a retry with the same `Idempotency-Key` replays its first answer even after that window has moved) and `DELETE /admin/blocked-addresses/{range}`, with `{range}` a URL-encoded canonical CIDR (a single address is `/32` or `/128`; an IPv4-mapped range is stored as IPv4), at most 1,024 entries, recorded in the history as `address.block` and `address.unblock`.
- A block with an expiry ends when the clock of the host reaches it. A clock that jumps ahead ends the block early, and the next change of the list removes the entry. Leave the expiry out for a range that must stay blocked.
- The client address is the direct peer of the connection.

## Upstreams

### Address forms

- An upstream is either `{"id": "orders", "dial": "127.0.0.1:9502"}` (plain HTTP to an address on the gateway's host) or, in schema version 5, `{"id": "orders", "url": "https://orders.internal:8443", "tls": "fetch", "host": "upstream"}`.
- A `url` is `http://` with a literal IP address, or `https://` with a literal IP address or a lower-case DNS name, with an optional port and nothing after it.
- An `http://` URL to an address other than loopback carries requests, identity assertions and bodies unencrypted across the network; the gateway names each such upstream in a `policy warning` log line at start and at each activation. Prefer `https://` with a TLS profile that holds a client certificate, so each side proves who it is.
- `tls` names a TLS profile of the gateway's settings (https only); `host` chooses the `Host` header the upstream receives: `inbound` keeps the client's (the default for http), `upstream` sends the URL's host (the default for https).

### Allowed addresses

- Loopback, private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`) and shared (`100.64.0.0/10`) addresses are allowed; public addresses only when the settings set `"upstream": {"allow_public_addresses": true}`.
- Unspecified, link-local (which includes `169.254.169.254`), multicast and broadcast addresses and the cloud metadata addresses `fd00:ec2::254`, `fd20:ce::254`, `100.100.100.200` and `168.63.129.16` are always refused. An IPv6 address of `64:ff9b::/96` (NAT64) or `2002::/16` (6to4) that carries such an IPv4 address is refused too, and so is every address of `64:ff9b:1::/48`.
- The address is checked when the policy is saved and again on the resolved address of every connection, just before it is made, so a DNS answer cannot lead elsewhere; a refused connection is answered `502 upstream_unavailable` with the security log reason `destination_refused`, and nothing is sent.

### TLS

- Connections use TLS 1.2 or later and HTTP/1.1, verify the certificate for the URL's host against the profile's CA file (or the system roots) and present the profile's client certificate.

### Connection reuse

- Upstream connections are kept and reused: up to `upstream.max_idle_per_upstream` idle connections per upstream (0 to 1,024, default 1,024, the default of `data.max_in_flight`, so at the defaults a connection is never closed for lack of room; a larger `data.max_in_flight` does not raise this maximum; 0 opens a new connection for every request and closes it after the response), each closed after `upstream.idle_conn_timeout` idle (default `30s`, `1s` to `5m`; keep it below the upstream server's own idle timeout).
- After a reload of the TLS profiles, the next request closes the idle connections made under the earlier settings, so the idle limit is never doubled.
- A response body has no size limit, as in Caddy, nginx and Traefik: it streams to the client as it arrives, and `upstream.read_idle_timeout` ends a response that stops sending, while the data listener's `write_timeout` bounds the whole answer.
- A `GET`, `HEAD` or `OPTIONS` without a body that fails on a reused connection before any response byte is sent once more on a new connection, as Go's transport and Caddy do.
- Any other request is sent once: one that fails on a reused connection is never sent again, and is answered like any exchange that may have reached the upstream (security log reason `outcome_unknown`). Requests that may change data are never retried.
- TLS sessions to https upstreams are resumed for at most `upstream.tls_session_lifetime` (default `1h`, `1m` to `24h`), with one session cache per TLS profile that a reload replaces; on a resumed session the upstream relies on the client certificate it verified in the first handshake.

### TLS profiles

- The settings list the profiles as `"upstream": {"tls_profiles": [{"id": "fetch", "ca_file": "/etc/apiward/fetch-ca.pem", "client_certificate_file": "/etc/apiward/gateway.crt", "client_key_file": "/etc/apiward/gateway.key"}]}` (up to 32; absolute paths; the key is PKCS #8 RSA of at least 2,048 bits or ECDSA P-256 and, on Unix, must not be readable by the group or others).
- They are read at start and again by `POST /admin/keys/reload`, which keeps the old ones if the new ones are invalid or drop a profile the active policy uses.
- `GET /admin/tls-profiles` lists them without paths or keys.
- A policy naming an unknown profile is refused `UNKNOWN_TLS_PROFILE`.
- Failed TLS connections are logged as `certificate_invalid` or `tls_handshake_failed`, with the address dialled as `upstream_address`.

## Capacity limits

- Capacity ceilings are settings under `limits`, each optional with today's default and a hard maximum: `policy_bytes` (65,536; also the maximum, the database's bound on a stored policy), `apis` (64, up to 256; also bounds upstreams), `operations` (256, up to 4,096), `roles` (64, up to 256), `permits` (4,096, up to 65,536), `rate_counters` (32,768, up to 1,048,576; about 257 bytes of memory each) and `monitor_window` (10,000 recent requests kept for live views, up to 100,000).
- A written `operations` or `permits` ceiling that no policy of `policy_bytes` can reach is refused at start, also when it equals the default: at most one operation for each 80 bytes and one permit for each 28 bytes. Leave the setting out to keep its default.
- A policy over a ceiling is refused `LIMIT_EXCEEDED`, so a policy saved under raised settings is refused by a gateway with lower ones.
- A token carries at most 64 roles whatever the role ceiling.
- `GET /admin/limits` reports the effective values.
- The offline commands and the `policy` package check against the defaults.

## Changing a policy

- `apiward policy validate --policy <file> [--config <settings>]` checks a policy file as the gateway checks a draft, with the default capacity limits or those of the settings file, and prints its warnings; it exits 0 only for a valid policy, so CI can run it on policy kept in Git. Upstream addresses and TLS profiles depend on the gateway's settings and are checked when the policy is activated.

Administrators change the policy through two workflows.

### Confirmed Policy Activation

- A new permanent policy starts as provisional and is enforced at once, with a confirmation deadline of 1 second to 24 hours.
- An administrator confirms it or rolls it back.
- If nobody confirms it in time, the gateway goes back to the previous policy by itself, also when it was stopped over the deadline.
- A provisional policy never admits a request after its deadline, even if the rollback runs late.
- Only one provisional policy can exist at a time, and each one ends exactly once.

### Temporary Policy Override

- An administrator can give a role one more operation or take one away, raise or lower an operation's rate limit, or block an operation, for 1 second to 24 hours.
- The change is applied on top of the permanent policy without changing it, and it ends by itself at its expiry time or when it is revoked.
- At its expiry time the gateway first records the end, then goes on with the policy without it. A request in this moment (some milliseconds) gets `503 gateway_unavailable` with `Retry-After: 1`. The end of a provisional policy that nobody confirmed does the same.
- It cannot skip token checks or request checks, reduce logging, open a blocked operation or change where requests go.
- Two overrides cannot change the same thing, and a new permanent policy that would clash with an override is refused.
- While a provisional policy waits for confirmation, no new override can be made.
- Rate counts carry over, so an override never gives a fresh quota.
- A restored backup never brings an old override back.
