# Embedding and modules

Back to the [README](../README.md).

## Embedding in a Go application

A Go program can run the gateway inside itself instead of beside it. The program serves the gateway's data plane on its own HTTP server; the gateway keeps its Admin API and metrics listeners, its database, its audit log and its start and stop. Every request still passes the full pipeline.

```go
cfg, err := apiward.LoadConfig("apiward.json") // the same file `apiward run` reads
gw, err := apiward.New(cfg, logger)            // takes the deployment lock; binds nothing
err = gw.Start()                               // Admin API and metrics; requests admitted from now on
mux.Handle("/api/", http.StripPrefix("/api", gw)) // policy targets are the paths below /api
server := gw.Server(mux)                        // header size, timeouts and protocols from the configuration
server.Addr = ":8080"
// ... serve; on shutdown stop the server first, then:
err = gw.Stop(ctx)                             // waits for requests in progress, then closes the audit log
```

- Import `github.com/Alex-Zechariah-02/apiward`. The deployment is installed and its first policy published as for the binary (`apiward install`, then the Dashboard). The configuration's `data.listen` is still required and checked, but an embedded gateway never binds it.
- Before `Start`, every request is refused with `503 gateway_unavailable` and recorded; once `Stop` has waited for the requests in progress, or its context ended first, later ones are refused `503` before the pipeline, since the audit log is closing. While `Stop` waits, `/readyz` answers `503` and `/metrics` still answers; both listeners close after the wait. `Start` runs once.
- The gateway stops once, and `Stop` may be called again. When the context of a call ends first, that call returns `ErrIncomplete` and the stop goes on: the audit log and the database stay open until the last request has ended. A later call waits for the same stop and returns `nil` once every step has completed; a failed step, such as a last checkpoint that could not be signed, stays the result of every call. A program that exits before that leaves an unclean stop, which the next start reconciles.
- A request that never ends holds the deployment until the program exits, so give the server a write timeout (`Server` sets the configured one). Once the requests have ended, admin requests in progress get 5 s, and the rest of the stop (the last records, the audit log and the database) then 5 s. When a step takes longer, `Stop` returns `ErrIncomplete` and names it, and so does every later call: the gateway keeps the audit log and the deployment until that step has ended, or the program exits.
- Errors from `LoadConfig`, `New`, `Start` and `Stop` match exactly one of `ErrConfig`, `ErrLocked`, `ErrStorage`, `ErrListen`, `ErrStarted`, `ErrStopped` or `ErrIncomplete` with `errors.Is`. Refused requests are HTTP responses, never Go errors.
- Serve with the server `Server(handler)` returns (`nil` serves the gateway itself): it already carries the configured header size, timeouts and protocols, so set only its address or listener and TLS. Its HTTP/2 protocol errors are counted in `gateway_http2_errors_total`.
- `OPTIONS *` on that server reaches the gateway, which answers `400` and records it, as the binary's own server does.
- The server's `ConnContext` is also set, so each connection reads one request body at a time; without it an HTTP/2 connection could hold a body per stream. A `ConnContext` of your own must call the one already set.
- `New` refuses the settings only the gateway's own listener applies, naming them: `data.tls`, `data.redirect_http`, `data.max_connections`, `data.max_connections_per_address` and `data.listen_all_interfaces`. Your server owns its TLS, connection limit and addresses.
  - Body limits and every other check stay in the handler.
  - Do not rewrite `RemoteAddr` from client headers before the gateway: address lists and per-address rate limits read it.
- Package `github.com/Alex-Zechariah-02/apiward/policy` holds the policy document types, `Decode`, `Encode` (the canonical form: two policies with the same meaning encode to the same bytes) and `Check`, which answers offline whether a policy would allow a described request (route, access, roles and forwarded path; tokens, rate limits, bodies and blocked accounts need a running gateway). Use `DecodeWith` and `CheckWith` when checking a policy against a custom `*module.Registry`.
- `examples/embed` is a runnable host program with its own test.

### A log that cannot open

- `New` and `Start` succeed when the log folder is missing, a permission is missing or the disk returns an error. The gateway then answers `503 gateway_unavailable`, `/readyz` answers `503`, and it tries to open the log again once a second. Requests pass once the log is open; your program does nothing. [logs.md](logs.md#when-the-log-cannot-open) says what an operator sees and does.
- So `Start` without an error does not mean that requests are admitted. Ask `/readyz` on the metrics listener.
- A log that another process holds is `ErrLocked` from `New`. A log of a newer version, or an unsafe file in its place, is `ErrStorage`. When the gateway meets such a newer version or unsafe file only later, it stays up and refuses every request, because only your program can end the process. Correct the cause, stop the gateway and open a new one.
- `Start` waits for the records of the start for at most `gateway.audit_timeout`, while the metrics and health listeners already answer.
- `Stop` of a gateway whose log never opened returns `ErrIncomplete` with the cause.
- The log's own messages go to `slog.Default()`, not to the logger that you pass to `New`. `Stop` waits at most 20 ms for the last of them, and never past its context. Whoever reads them can therefore not hold up a stop.

## Compile-time modules

- A module adds a check to the request pipeline at build time.
- It implements `module.Control` from `github.com/Alex-Zechariah-02/apiward/module` and passes its controls to `module.NewRegistry`, which validates every control once and reads its `Info` once (the gateway keeps that immutable registry). Pass the registry to an embedded gateway with `cfg.WithModules(reg)` or to a custom binary (a copy of `cmd/apiward`, built with plain `go build`) with `gateway.MainWith(os.Args[1:], reg)`.
- There is no runtime loading.

- Phases are fixed in code, never configured: `ingress` (after the ingress checks, before a policy is captured), `identity` (after token verification), `authorise` (after roles and blocked accounts), `traffic` (after the rate limit) and `validate` (after body and header validation).
  - Within a phase the built-in control runs first, then modules in ID order.
  - A module cannot skip a later stage and never forwards anything.
- A module's settings are the operation member named by its ID.
  - They are compiled once with the policy; a `Compile` error or panic refuses the draft with `MODULE_FAILED`, and the gateway's own log names the module, the operation and the cause (`module did not compile`, with the stack of a panic).
  - A member no module in the build reads is refused with `UNKNOWN_FIELD` naming the member, also in a policy built in code (`Operation.Modules`), so a policy written for another build never loses a check silently.
  - A setting must pass the policy's JSON bounds (nesting, value count); it is stored with its object members sorted, so one meaning has one form.
  - Member names inside a setting may use any case and characters (`maxItems`, `$ref`), as inside a schema; repeated names are still refused.
  - Ingress modules take no settings.
- A check sees a copy of the method, path, client address, headers (without the bearer token) and the verified subject and roles: no body and no connection.
  - `Refuse` ends the request with a 4xx status and code; `Fail`, a panic or a missing result ends it with `503 gateway_unavailable`. The gateway's own log names a panic's module, request ID, value and stack (`panic in module`), at most one line a minute for each module, with the number of panics in `count`.
  - A `Fail` reason is recorded when it is 1 to 128 bytes of printable ASCII, otherwise as `invalid failure reason`; it never holds request data.
  - The header map is copied once per phase and shared by its checks: a check reads it and never changes it.
  - A phase's checks together are bounded by `data.write_timeout`; a phase that runs past it fails the request.
  - A module that keeps per-key state bounds it itself and fails closed when full; it never keeps mutable package-level state.
- Each request record holds a `modules` member with every non-built-in module's result (`PASS`, `REJECT`, `FAIL`, `NA` for not configured, `NE` for not reached); a module refusal or failure is recorded at the stage of its phase. `apiward version` and `GET /admin/status` (`build`) list the version, the Go toolchain and every compiled-in control, the five built-ins (`jwt`, `rbac`, `rate`, `body`, `validation`) included; the Dashboard shows them on the Team page.
