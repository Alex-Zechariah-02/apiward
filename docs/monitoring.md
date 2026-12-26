# Monitoring

What the gateway reports about its own traffic: the metrics listener, the Admin API's monitoring reads and the window of recent requests they come from. Security log records: [logs.md](logs.md). Listener settings: [settings.md](settings.md).

## Metrics

- `GET /metrics` on the metrics listener answers in the Prometheus text format.
- `gateway_requests_total{api, operation, decision, code, module}` counts each request's outcome.
- `decision` is one of `allowed`, `refused`, `failed` (the gateway's own error) and `upstream_failed` (the service gave no complete answer).
- Requests the gateway marks `unknown` after an unclean stop appear only in the security log, not in this metric.
- `code` is the outcome code the client was answered, or a module's refusal code; free text never becomes a label.
- A module failure is counted with `code="gateway_unavailable"` and `module` naming the module.
- At most 4,096 request series are kept; later new series are counted with `unknown` labels and their requests in `gateway_metric_series_dropped_total`.
- `gateway_request_duration_seconds{api}` is a histogram of the whole request time, buckets 0.1 ms to 10 s.
- `apiward_gateway_overhead_seconds{api}` is the gateway's own time of a forwarded request (the whole time minus the upstream's); `apiward_upstream_seconds{api}` the upstream's, from sending the request to its response headers.
- Both have buckets 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.1, 1 and 10 seconds; requests that never reached an upstream are not in them.
- `gateway_recent_requests` is the number of requests the window of recent requests holds; `gateway_window_oldest_seconds` the age of its oldest.
- `gateway_live_views` is the number of open live views (at most 8).
- `gateway_event_stream_dropped_total` counts the requests that a live view missed because it fell behind.
- Label values are escaped as the text format requires; invalid UTF-8 is replaced.

## Window of recent requests

- The gateway keeps the last `limits.monitor_window` requests (default 10,000) in memory for the live views, the traffic summary, the refusal-spike alert and the impact preview.
- At high rates the window covers less time: at 1,000 requests a second, 10,000 requests are about 10 seconds.
- A request's `time` is the time of its final audit record, the same `time` `GET /admin/security-log` shows; the window counts each request at that time.

## Admin API reads

- `GET /admin/health` needs no session; it answers `{"state"}` with `200` in normal, bootstrap and recovery mode, and `503` with `"unavailable"` otherwise.
- `GET /admin/traffic?window=60|300|3600` summarises the window's requests; `covers_from` and `complete` say from when the answer holds every request. A refusal by an extension module is counted apart, with the ID of the module in `module`.
- When the gateway started recording inside the time asked for, or the window has dropped requests from inside it, `complete` is `false` and `covers_from` is the earliest time covered (never before this process started); the Dashboard draws the seconds before it as no data.
- `previous` (the window before) is `null` when its window starts before the gateway started recording or when the window has dropped requests from inside it.
- `GET /admin/events` lists recent requests, newest first, filtered by `ref`, `subject`, `operation` and `decision` (any of the four decisions); `GET /admin/events/stream` streams them (Server-Sent Events).
- Each request view carries `upstream` (the service it was bound to) and `forwarded_path` (the path sent, only when the endpoint's forward rule changed it); both are `null` when absent.
- A live view checks its session at least once a second while requests arrive and every 15 seconds while idle; a sign-out or revocation ends it at once.
- `GET /admin/policy` sends an `ETag`; a request with `If-None-Match` naming it is answered `304` without the document.
- `GET /admin/alerts` raises A1 (refusal spike) only when the window still holds every request of the 16 minutes the rule compares; after the window dropped requests from that time, A1 is withheld.
- In library mode (a host program serves the data plane) `GET /admin/advice` lists W6 (severity `info`): the gateway cannot confirm the host's transport is HTTPS.
- `GET /admin/advice` evaluates unused permissions (`U1`) from admitted `(role, operation)` use tracked in memory and persisted to SQLite once a minute and at stop (a start that cannot read the stored use adds it at the next save instead), over a 30-day sliding window (`window_days: 30`), withheld until tracking covers at least 60 minutes and 500 admitted requests.
- `gateway_upstream_connections_idle`, `gateway_upstream_dials_total` and `gateway_upstream_reuses_total` show the upstream connection pool: idle connections now, and connections dialled and reused since the start.
- `gateway_listener_failures_total` counts metrics, health and redirect listeners that stopped on an error; the data plane keeps serving.
- `gateway_audit_records_lost_total`, `gateway_audit_evictions_total` and `gateway_blocked_addresses` count refused audit records written in loss records, security log files evicted (each after its `audit.evicted` record), and the blocked address ranges; the security log's archive, disk and save-wait metrics are in [settings.md](settings.md#security-log).
- `gateway_audit_chain_batches_total` counts `audit.chain` records written since start; `gateway_audit_last_checkpoint_timestamp_seconds` is the Unix time of the last signed checkpoint (`0` before the first). Copy the signed checkpoint itself off the host from `audit_checkpoint` in `GET /admin/status` ([logs.md](logs.md#tamper-evidence)).
- `gateway_tls_certificate_not_after_seconds{role, profile}` reports the leaf certificate's expiry in Unix seconds for the data listener when TLS is on (`role="data"`, `profile=""`) and for each upstream TLS profile with a client certificate (`role="upstream"`, `profile=<id>`), updated at start and on reload.
- `GET /admin/alerts` raises A5 for each such certificate with less than 14 days left (`medium`) or less than 3 days left or expired (`critical`), naming its role and profile.

## Profiles

With `gateway.admin_profiling` on ([settings.md](settings.md#profiling)), `GET /admin/profiles/{name}` returns one of Go's standard runtime profiles:

| Name | Shows |
|---|---|
| `cpu` | Where the gateway spends CPU time, recorded for `seconds` (1 to 60, default 30) |
| `trace` | An execution trace (goroutines, system calls, garbage collection), recorded for `seconds` |
| `heap` | Memory in use, by the code that allocated it, as of the last garbage collection |
| `allocs` | All memory allocated since the start |
| `goroutine` | The stack of every goroutine |
| `block` | Where goroutines waited on channels and locks |
| `mutex` | Which code held a lock that others waited for |

Sign in, fetch and read a profile with curl and the Go tools. `login.json` holds `{"name": "...", "password": "..."}`; keep it and `session.txt` private, and delete both afterwards. Use the address in `gateway.admin_listen`:

```sh
curl --fail --cookie-jar session.txt --header 'Origin: http://127.0.0.1:9440' \
  --header 'Content-Type: application/json' --data @login.json http://127.0.0.1:9440/admin/session
curl --fail --cookie session.txt --output cpu.pprof 'http://127.0.0.1:9440/admin/profiles/cpu?seconds=30'
go tool pprof -top cpu.pprof
go tool pprof -http=localhost:8000 cpu.pprof

curl --fail --cookie session.txt --output trace.out 'http://127.0.0.1:9440/admin/profiles/trace?seconds=5'
go tool trace trace.out
```

- An administrator without all four permissions is answered `403`. One CPU profile or trace runs at a time; a second one is answered `409 busy`. When the security log cannot save the record of the fetch, the answer is `503 unavailable`.
- A recording ends when its client leaves. It ends without an answer when the session ends. A stop of the gateway ends it early, and the client receives the part recorded until then; `go tool pprof` prints the real duration.
- After the recording, a client has 30 seconds to read the rest, and 2.5 seconds once the gateway stops; then its connection is closed, so an incomplete profile never looks complete. For a trace that is cut, ask for fewer `seconds` or use a faster connection. A `gateway.shutdown_grace` under 3 seconds can end first, and the stop is then reported as incomplete.
- A profile holds function names, source file paths, goroutine stacks, and the paths of the program and its system libraries. From the standalone gateway it holds no request data, keys or command line. Treat it as private all the same: it tells a reader which code and versions the host runs.
- In library mode a profile covers the whole host program, also the labels, trace messages and task names that the program gives to Go's `pprof` and `trace` packages: check that they hold no private data. The first gateway with the setting on sets the program's block and mutex sampling rates, and the stop of the last one sets the block rate to 0 and the mutex rate back to its earlier value.
- While the setting is on, the gateway records every wait of 10 µs or longer on a channel or lock and samples shorter ones, and it samples one in 100 contended lock events; both profiles stay empty without this.
- Those samples add work to channel waits and contended locks. A CPU profile or a trace costs more while it runs, and a trace of a busy gateway can be large: ask for a few seconds.
- For `heap` and `allocs` Go samples about one allocation for each 512 KiB, also while the setting is off.
