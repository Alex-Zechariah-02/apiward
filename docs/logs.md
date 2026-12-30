# Security log

What the gateway records, when a record is waited for, and how to read the log. Settings: [settings.md](settings.md#security-log).

## Files

- The active file is `gateway.audit_log`; the gateway takes an exclusive lock on `<audit_log>.lock` (mode `0600`, left in place) after the deployment lock, resolves links in the parent folder before deriving names, and checks live-folder and lock-file identity before rotating, replacing or recovering. Another process holding the log, an unsafe active or lock file (link, reparse point, hard link, directory or pipe), or unsupported locking stops the start with exit status `1`. A missing folder, a missing permission or a disk error does not: see [When the log cannot open](#when-the-log-cannot-open). When the log's folder or lock file is replaced while the gateway runs, the gateway changes nothing in the new place and refuses protected requests. It keeps its records, looks for its own folder and lock once a second, and goes on when they are back.
- A rotated file is named by the UTC time it was rotated, to the millisecond (`audit-2026-11-19T08-22-33.123.log` for `audit.log`), so names sort by age and never repeat.
- When the active file holds recovery records that contradict it, the start sets it aside unchanged, logs `audit file set aside: its recovery records contradict it` and goes on in a new file.
- A version refuses a log that a newer version wrote. Before it changes a log file, the gateway, an embedding program or an operator command reads the schema of the newest readable record, in the active file or else in the newest rotated file that has one. When it cannot continue that schema, it stops with exit status `1` and `security log <path> has schema <n>, which this version cannot continue`. The same holds for a log that the gateway meets only while it runs.
- Rotated files are compressed to `<name>.gz` in the archive folder (`gateway.audit_archive`), in 1 MiB gzip members; `gzip -dc` reads one, and its gzip header comment holds the first and last record times and the SHA-256 of the uncompressed content.
- When one folder holds a rotated file both plain and compressed and one of the two cannot be read, only the plain one is listed and searched, and `files_missing` does not name the other. The gateway logs a warning with its path at each start.
- Each line is one JSON record with `schema`, `event_id`, `time`, `seq` and `kind`, plus the fields of its kind.
- `seq` numbers one run's records in file order, rising by one; records refused for lack of room leave no gap and are counted in `audit.loss`.
- A record never exceeds 64 KiB: one that would is replaced by `audit.unwritable` with its request ID, decision and status, `target` its kind and `reason` `too_large`.
- The active file is kept at mode `0600`, also when an existing file had a wider mode; new, renamed and deleted file names are synced to disk with their directory.
- Records never hold tokens, passwords, cookies or request bodies.
- **Waited for**: the gateway goes on only after the record is on disk; when it cannot be written, the action is refused.
- **Queued**: the record is written with the next batch; a record that finds no room is counted, and the count is written as `audit.loss`. When it was not a refusal (`request.rejected`, `request.preflight`, `admin.rejected` or `admin.denied`), or when it refused a request already admitted, the next stop is reported as incomplete and names its kind.
- **Changes already made**: when the outcome of a stored change cannot be saved, the gateway stops admitting and tries again. A stop before that outcome is saved is incomplete too.

## When the log cannot open

The gateway forwards no protected request without a saved record. When its log folder is missing, a permission is missing or the disk returns an error, the gateway starts, refuses protected requests and tries to open the log again one second after each attempt. It goes on by itself once the log opens. You do not restart it.

What you see meanwhile:

- Protected requests get `503 gateway_unavailable`, and nothing reaches an upstream.
- `/readyz` answers `503`, `apiward health` fails, and `/livez` answers `200`: the process works, so a restart does not help.
- `/metrics` answers. `gateway_policy_revision` is `0`, because no policy is in force before the log has the records of the start.
- The gateway's own output holds the line `audit log not open; protected admission refused until it is`, with `path` and the cause in `error`. It comes once for each new cause, not for each attempt.
- `GET /admin/health` answers `503` with `unavailable`. Nobody can sign in to the Dashboard, because each sign-in needs its record first.

What you do:

1. Read `error` in that line and correct the cause: mount the disk, create the folder, or give the gateway's user the right to read and write the folder and its files.
2. Wait for the line `audit log open`. Requests are admitted about two seconds after the correction, or later on a slow disk.
3. Look at `/readyz`: it answers `200` again.

Records of the time without the log:

- The gateway keeps its queued records in memory and writes them when the log opens. A record that finds no room in the queue is counted in `audit.loss`.
- The records of the start (`gateway.started`, `gateway.weakened`, `gateway.key`) carry the time of the start, not of the opening. In a log that opened late, `gateway.started` can stand before `controller.reconciled`.
- A stop before the log opened cannot save these records: it is incomplete (exit status `3`) and names the cause.

What appears later can also be a log that no attempt can open:

| The gateway finds | What it does | What you do |
|---|---|---|
| A log that another process holds | Changes no file, writes `security log <path> is held by another process` in `error`, and tries again each second | Stop the other process, or give each gateway its own `gateway.audit_log` |
| A log of a newer version | `apiward run` stops with exit status `1` and the line `the security log was refused; stopping` | Start the newer version, or move the log and its archive away |
| A link, a folder or a pipe in place of a log file, or a path that now names another file of the gateway | The same | Correct the path, then start the gateway |

An embedded gateway does not end its host program: it stays up and refuses requests ([embedding.md](embedding.md#a-log-that-cannot-open)). An operator command does not wait: it fails with the cause and changes nothing.

## Request records

| Kind | Written when | Record |
|---|---|---|
| `request.admitted` | A request passed every check, before it is forwarded | Waited for |
| `request.forwarded` | The upstream exchange ended | Queued |
| `request.rejected` | A check refused the request, or enforcement failed | Queued |
| `request.preflight` | The gateway answered an `OPTIONS` request itself: a browser preflight, or one with `Max-Forwards: 0` (code `max_forwards`) | Queued |

- An admission record's `AUDIT` stage reads `PASS`: it is written only when that stage passes.
- An admission whose record is not on disk within `gateway.audit_timeout` is answered `503` with `Retry-After: 1` and recorded as `request.rejected` at `AUDIT` with reason `audit_timeout`; reason `client_cancelled` means that the client left during that wait. If the writer had not yet taken the admission record, it is withdrawn and never written; otherwise the rejection follows it and supersedes it (same `request_id`).
- A client that leaves after its admission is written and before the request is handed to the upstream is recorded as `request.rejected` at `BIND` with reason `client_cancelled`: nothing was sent.
- `request.forwarded` also holds `upstream_ms`: the time from sending the request upstream to its response headers (monotonic clock). `duration_ms` minus `upstream_ms` is the gateway's own share.
- A request record holds the request ID, method, path, client address, policy version, operation, API, account, roles, the result of each check, status, error code and duration.
- A recorded method is cut at 32 bytes and a path at 256 (`path_truncated` marks the path; no member marks the method, so a stored method of exactly 32 bytes may be a cut one).
- A request whose identity assertion would exceed 4,096 bytes (a very long path or many roles) is refused `400` at `BIND` with reason `assertion_too_large`, since upstreams may refuse a longer header.
- A failure inside the gateway while forwarding is recorded as `request.forwarded` with decision `failed` and code `internal_error`, answered `500` when nothing was sent yet.
- Refusals before any policy applies (overload, oversized or malformed requests, tunnels, upgrades) write no request record; they are counted per reason and address in `audit.ingress_summary` once a minute.
- Policy refusals (`401`, `403`, `429`) and unauthenticated route or canonical-path refusals (`404` or `405` at `ROUTE`, `400` at `CANONICAL`, and `400` at `ROUTE` for an invalid `Max-Forwards`) and refused CORS preflights are recorded in full up to 60 per client address per minute; further ones from that address in the same minute are counted in the same summary under `<stage>/<reason>/<operation>`, with exact counts, so a flood cannot push older records out of the log. Every other refusal, admission and outcome gets a record of its own; one that finds no room in the queue is counted in `audit.loss`.

## Administrator records

| Kind | Written when | Record |
|---|---|---|
| `admin.authenticated` | Sign-in succeeded, before the session is handed out | Waited for |
| `admin.logout` | A sign-out ended its session | Queued |
| `admin.session_ended` | The gateway ended an administrator session: `reason` is `replaced` (a new sign-in from the same browser), `session_limit` (the oldest session of an administrator at the limit) or `credential_changed` (a new password, or lost access) | Queued |
| `admin.read` | An authenticated read, including the read-only POST requests (access check, impact preview, temporary rule check) | Queued; waited for when it is a fetch of a runtime profile |
| `admin.rejected` | A request without a valid session was refused, or the gateway could not answer it | Queued |
| `admin.denied` | A signed-in administrator's request was refused | Queued |

- `gateway.audit_ignore_reads` leaves out successful reads of the paths the Dashboard repeats ([settings.md](settings.md#security-log)).
- Each fetch of a runtime profile (`/admin/profiles/{name}`) writes `admin.read`, even when `gateway.audit_ignore_reads` names its path. The record is saved before the profile starts; when it cannot be saved within `gateway.audit_timeout`, 28 seconds at most, the answer is `503 unavailable` and no profile is sent. A fetch refused later (`400`, `404` or `409`) keeps the record of its attempt.
- `admin.session_ended` names the administrator of the ended session in `actor`, and `session` is the value that `admin.authenticated` recorded for it. An end by idle time or lifetime writes no record. A stop of the gateway ends every session and writes none either.
- A refusal record names its reason: for example `bad_credentials`, `locked`, `throttled`, `csrf`, `permission`; `store`, `audit`, `busy` and `log` mean a part of the gateway failed.

## Change records

| Kind | Written when | Record |
|---|---|---|
| `transition.intent` | Before any change is committed to the database | Waited for |
| `transition.committed` | A change without a new policy version was committed (draft change, enrolment, password) | Waited for |
| `transition.published` | A change published a new policy version | Waited for |
| `cpa.activated`, `cpa.confirmed`, `cpa.rolled_back`, `cpa.timed_out` | A policy went on trial, was kept, was undone, or its trial ended | Waited for |
| `tpo.created`, `tpo.revoked`, `tpo.expired` | A temporary rule began, was revoked or ended | Waited for |
| `account.block`, `account.unblock`, `address.block`, `address.unblock`, `keys.reload` | A blocked-list change or a key reload took effect | Waited for |
| `transition.rejected`, `cpa.rejected`, `tpo.rejected` | A change was refused (reason `UNAVAILABLE` while the gateway stops or has no database) | Waited for when the rejection is stored in the database, otherwise queued |
| `tpo.validated` | A temporary rule passed its check without being created | Queued |
| `transition.failed` | The database could not complete a change | Waited for after an intent, else queued |
| `controller.reconciled` | The gateway reconciled its stored state at start, before it serves the policy | Waited for |
| `controller.unavailable` | The gateway stopped accepting protected requests; `reason` is the state code, `error` the detail | Queued |

- Temporary rules and a trial whose times run out by the same check end together: each keeps its own `transition.intent` and outcome record (`tpo.expired`, `cpa.timed_out`), and every outcome names the one policy generation published for them all.
- At startup, the controller checks the retained audit files for outcomes whose database receipt is missing. It records the receipt for an existing event or writes the missing event under its own kind. A backfilled commit uses reason `reconciled`, and a backfilled rejection keeps its stored reason.
- While the archive folder is away (it cannot be listed, or it is not the folder that the gateway used before, such as an empty mount point) and may hold an outcome's record, that outcome stays pending and the gateway starts; the first start with that archive back, or with a file in a new one, settles it. This holds for every outcome of an earlier run whose record is not in the files at hand, however new it is: after a clock set back, times do not prove that the archive lacks it. The same holds while a damaged compressed file may hold the record and nothing proves the archived file of its name a copy: repair or delete the damaged file. An outcome of the current run is written at once when the archive folder can be listed and the files at hand go back to before its first attempt.
- When an outcome or its receipt could not be written, the gateway tries again without a restart. It then searches only the files written since its first attempt, and compares file names rather than record times, so a clock that was set back does not lead to a second record. While a stalled disk still holds the first attempt's record, the gateway writes no other one: it refuses protected requests and looks again after a pause of at most a minute.
- When startup settles an overdue override or policy trial, it reuses a retained intent for the same automatic transition ID. An intent that it cannot confirm, because the archive is away or a file is missing or damaged, is written again, so the ending never waits.
- A stored outcome also stays pending while a missing file, or a damaged batch and what follows it in its run, may hold its record. The warning `incomplete transition evidence` names the first such file and byte offset. For recovery records that contradict the log it also gives the reason, the number of outcomes that stay open and the first of their IDs.
- So a `transition.intent` without an outcome record means the change was not committed: every committed change has its outcome record once the gateway has started again with its archive folder in place and its files whole.
- The state codes of `controller.unavailable`, also the `state` of `GET /admin/status`: `store_unavailable`, `audit_reconcile_failed` (the audit log refused a record the controller needs; retried until it is recorded), `clock_regression` (reset offline with `apiward recover-clock --config <file>` after fixing the host clock), `rollback_target_invalid`, `deadline_mismatch`, `transition_incomplete`, `policy_invalid`, or the stored mode that serves no policy. The detail stays in the log and the gateway's own output.

## Gateway and operator records

| Kind | Written when | Record |
|---|---|---|
| `gateway.started` | The gateway opened its deployment and bound every listener (a bind that fails is reported on stderr and leaves no `gateway.started`): `file` names the settings file, `sha256` its digest, `settings_resolved_digest` the SHA-256 of the settings after `${NAME}` replacement | Saved before the first protected request |
| `gateway.weakened` | After `gateway.started`, once for each setting in force that weakens protection: `target` names the setting, `reason` holds its start-log warning. Reads added to `gateway.audit_ignore_reads` get the warning but no record | Saved before the first protected request |
| `gateway.reloaded` | A `POST /admin/keys/reload` applied the settings file: `file`, `sha256` and `settings_resolved_digest` as in `gateway.started` | Queued |
| `gateway.key` | At start, once per key in force: `target` the key ID, `reason` `verification` (a token key, `sha256` its fingerprint) or `assertion` (the identity key, whose ID is its thumbprint) | Saved before the first protected request |
| `tls.reloaded` | A listener certificate reload succeeded; `expires_at` is the new certificate's expiry | Queued |
| `tls.reload_failed` | A listener certificate reload failed; the old certificate stays | Queued |
| `tls.certificate_expiring` | Daily while the listener certificate expires within 14 days | Queued |
| `operator.backup` | `apiward backup` wrote a backup | Waited for |
| `operator.clock_reset` | `apiward recover-clock` reset `high_water` (`old_high_water`, `new_high_water`, `ended_transitions`) | Waited for |
| `audit.rotated` | The active file was rotated | With its batch |
| `audit.archived` | A rotated file was compressed and moved (`file`, `bytes` and `sha256` of the uncompressed file, `archived_bytes`, `first_record`, `last_record`, `target` `archive` or `live`) | Before the original is deleted |
| `audit.evicted` | The oldest file was deleted (`file`, `bytes` and `sha256` as stored, `first_record`, `last_record`, `reason` `archive_budget`, `log_budget` or `disk_pressure`, `target`); uses `<file>.evict.reserve` when the log has no space | Before the deletion |
| `audit.loss` | Records were dropped for lack of room since the last batch | With its batch |
| `audit.recovered` | At start, the last record of the active file had been cut off (`file`, `offset`; an absent `offset` is 0); with reason `storage_space`, writing resumed after the file system had no space (`duration_ms` how long, `lost` the records counted meanwhile); with reason `sync_failed` or `rotation_failed`, the active file was replaced (`file` the suspect file, `offset` the end of its last synced batch); the new file starts with this record in place of `audit.rotated` | Queued |
| `audit.chain` | Every written batch: `sha256` is the chain head after the batch | Ends its batch |
| `audit.checkpoint` | Once a minute, at each rotation and at a clean stop: `sha256` the chain head, `target` the identity key ID, `signature` its signature | With its batch |
| `audit.closed` | A clean stop; nothing follows it but its chain record, and without that record whole the next start does not take the stop for clean. It is left out when a request or task was still running, a record other than a refusal was lost, the last checkpoint could not be signed, the log was full or not writable, or the stop took longer than its 5 s ([settings.md](settings.md#timeouts)) | Last |
| `request.outcome_unknown` | At a start after an unclean stop, once per admission without an outcome in the time before the stop that [settings.md](settings.md#timeouts) states (`reason` `unclean_stop`) | Queued |
| `audit.reconciled` | After the `request.outcome_unknown` records, with the count of those that this start wrote in `counts.outcome_unknown`, and in `counts.unreadable` the scanned records that prove nothing (only when there are any): those of a damaged batch and of what follows it in its run, and one for each missing file. They can hold an outcome, so no admission before them is marked | Queued |
| `audit.unwritable` | A record would exceed 64 KiB; it stands in for that record | In its place |
| `audit.ingress_summary` | Refusals before any policy applied were counted | Once a minute |

- Operator commands (`install`, `enrol`, `disable`, `migrate`, `restore`) write `transition.intent` and `transition.committed` around their change; `recover-clock` writes `transition.intent` and `operator.clock_reset`.

## Tamper evidence

- Each batch extends a SHA-256 chain: the head is SHA-256 of the previous head and the batch's bytes, starting from zero at each start of the gateway, and the batch ends with `audit.chain` naming it.
- `audit.checkpoint` signs the head with the identity key (the key upstreams verify assertions with) once a minute, at rotation and at a clean stop; an operator command signs its own run the same way, so `audit verify` accepts it (before `install` creates the key, or under `upstream.unsigned_identity`, it signs nothing).
- A checkpoint the key fails to sign is skipped and logged to stderr as `audit checkpoint not signed` with its error; the chain goes on. At a stop, the log then ends without `audit.closed` and the stop is incomplete.
- `apiward audit verify --jwks <key set> <files…>` recomputes the chain over the files, oldest first, and checks every checkpoint; it names the first record altered, added or removed in each run by the byte offset of its batch, each batch with another fault, each compressed file whose content does not match its header's SHA-256, each missing file, and each recovery that names a file which is not there, unless the files given start after it. With keys, every run needs at least one verifiable checkpoint (otherwise one problem, including a run that has not yet written one or ended without a clean stop), and an `audit.evicted` record explains a missing file only when a verified checkpoint of its run covers it. When a file of a run is not given, it anchors what follows at the next file's signed checkpoint (listed in `anchored_files`), or reports one problem when that batch has no verifiable checkpoint while still checking later records.
- Records after the last chain record of an unclean stop are reported in `unchained_records`, and those that a recovery took out of a file replaced after a failed sync in `excluded_records`, not as altered. Neither are verified. With keys, a verified checkpoint must cover the `audit.recovered` record that excludes them.
- Keep the public key of every identity key as long as the files it signed: after a key change, files from before and after it verify only with a set that holds both, `apiward audit verify --jwks audit-keys.json <files before the change…> <files after the change…>`; with the new key alone each older checkpoint is a problem. [keys.md](keys.md), "Replacing keys", says how to save that set.
- `GET /admin/status` returns the latest signed checkpoint in `audit_checkpoint` (or `null` before the first checkpoint or under `upstream.unsigned_identity`); copy checkpoints off the host regularly. `gateway_audit_chain_batches_total` and `gateway_audit_last_checkpoint_timestamp_seconds` on the metrics listener track chain progress.
- Limit: anyone with root on the host holds the identity key and can rewrite and re-sign the tail; only heads or checkpoints copied off the host bound that.

## Reading the log

- The files are plain JSON lines: `jq` or any log shipper reads them.
- `GET /admin/security-log` (permission `read_history`) searches the final record of each request, preflights that the gateway answered itself included, in the active, rotated and archived files, newest first, by request ID, account, operation, decision and time, 50 rows a page unless `limit` (1 to 100) says otherwise; a repeated or empty filter, `limit` or `after` is refused.
- A search or an export shows only requests whose record counts: their batch ends with an `audit.chain` that fits it, and no recovery took it out of the log. A batch that a crash cut or that a failed sync left behind is left out. In the active file a search reads up to the last record that was synced when it began.
- Damage is never shown as a request. `unreadable_lines` counts the records of an altered batch, and those of a schema newer than this version reads. Later batches of the same run are shown when they are whole themselves, and the answer is not `complete`. The same holds when recovery records contradict each other or name a missing file, when another program has shortened the active file, and when a batch, with the records that decide about it, is longer than a page may read.
- `format=csv` or `format=json` exports up to 10,000 rows within 256 MiB of reading, so an export refuses `limit`; the CSV escapes values a spreadsheet would run as formulas.
- Searches and exports open the files one at a time, each only when the search reaches it, and stop when the client leaves. The cost of a page depends on what it reads, not on how much the archive holds.
- A search covers the files that were there when it began. A rotation or a move to the archive meanwhile neither fails it nor hides a record. A file that the gateway evicts before the search reaches it is left out, as if it had been evicted before the search.
- At most the one file that a search is reading keeps its disk space after an eviction.
- `next` names a file that is still there when the answer is made, and is `null` when no older file is left. A file moved away during the search is in `files_missing` under the rule for every search ([settings.md](settings.md#security-log)); a file that the gateway evicted is not. If the files cannot be read again after the search, the answer keeps the requests found and its `next` and is not `complete`; the gateway logs the cause and counts it in `gateway_admin_failures_total{reason="log"}`.
- `next` goes on only in the file that the search stopped in or before, wherever that file is now. When the file is gone, or only a different file of the same name is left, the answer is 410 `cursor_gone`: start the search again. A `next` from an earlier version that names a rotated file can get 410 too. To prove the file, a page that stops at a rotated file reads its first record, and the page after it reads that record twice. Each read is at most 64 KiB and counts towards the page's byte limit. If that file cannot be read when the page ends, `next` goes on from the end of the last file read, and the answer is not `complete`; a read error is logged and counted as in the line above.
- To tell a copy of a rotated file from a different file of its name, a search compares their sizes and up to 4 KiB at each end. These reads count towards the page's byte limit. Of a plain file and its compressed copy it reads the plain one, so if that one is damaged in the middle, the search does not show the records of the damaged batch and counts them in `unreadable_lines`.
- A page or an export opens at most 256 files, then stops and names where to go on in `next`, as it does at its byte limit.
- `files_missing` names the gaps that this page met between the files it read; join the lists of all pages. A later page can name a file again, and it can still read a file that an earlier page named because the archive folder did not open. A file that was there when the search began and has gone since is named too, unless the gateway evicted it. So is a compressed file in the log folder whose header cannot be read while the archive holds a whole file of its name: the search reads the archived one, which may differ. Every page names it.
- An answer is `complete` when no page follows, neither it nor an earlier page of the search found a file missing or a part of the log that does not count, and the gateway could list its archive folder.
- To read archived files, a search opens the archive folder once, checks that it is the log's own, and reads every archived file from there until the page or export ends. If the folder does not open, or another disk has taken its path since the search listed it, the search reads nothing there, names the archived files that it reached in `files_missing` and is not `complete`. Until the search ends, the open folder can delay an unmount, and a rename on Windows.
- An archive folder that does not exist counts as one that cannot be listed, and so does another folder in its place, such as the empty mount point of a disconnected disk or a new disk ([settings.md](settings.md#security-log) tells what to do after a change of disk). While the archive folder cannot be listed, `files_missing` names the newest file that the search could not reach, also when that file was evicted; it stays empty when no readable record names one.
- `GET /admin/alerts` reads the active file's last 1 MiB for its write rate (a damaged record there gives no rate and counts as a `log` failure); `GET /admin/advice` reads tracked permission use from the database instead of scanning log files.
- The Dashboard's Security Log page uses these endpoints; its live views read the gateway's memory, not the files.
- `gateway_audit_bytes` and `gateway_audit_budget_bytes` on the metrics listener show how full the log is.
- `gateway_key_reload_failures_total` counts key reloads refused because the keys or the settings beside them were invalid.
- `gateway_admin_failures_total{reason}` counts Admin API requests the gateway could not answer itself, or not fully: `store`, `audit`, `busy`, `log`, `streams` (every live-view slot in use).
- `/readyz` answers `503` while the log refuses records: it is not open yet, has failed, has no space, is replacing its file, or is full under `refuse`.
