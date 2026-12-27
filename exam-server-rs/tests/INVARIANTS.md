# Invariant register and regression coverage

Scope: the local client, HTTP dashboard, SQLite summaries and preview outbox. The starting point is the **working tree**, not just commit `04d0022`. The six available commits are feature/CI changes, not a complete defect log. The two project reports, the existing example tests and the implementation supplied additional regression cases. Absence from this register is not evidence of correctness.

## What is proved

`python -B exam-server-rs/tests/prove_invariants.py` requires `z3-solver`. Each obligation rejects unsatisfiable assumptions and solver `unknown`, then asks for a counterexample. `PROVED` means that the counterexample query was unsatisfiable. `WITNESS` is an expected, satisfiable negative control. The models are handwritten; there is **no verified translation** from Rust, SQLite, JS or Tokio. Tests below exercise the implementations separately.

| Model | Claim and boundary | Link to implementation |
| --- | --- | --- |
| `grouping` | A nonempty group has more than one distinct value iff min differs from max. Base: one row. Step: append any rank in a total order. Use the same equality and ordering; discard NULL/empty device IDs first. Apply **separate** equality filters to account and device. | `src/risk.rs::cross_use_sets`, `tests/protocol.rs::detail_and_overview_agree_with_independent_group_oracle` |
| `history` | For either history array, a client holding the content associated with its last version may reuse it when versions match. A committed edit must issue a fresh version. A rollback must restore both content and version. Assumes correct invalidation, distinct tokens and serialized refreshes per view. | `src/session_stats.rs::history_versions`, `src/http_admin.rs::get_session_detail`, `tests/protocol.rs::conditional_histories_reconstruct_full_detail_across_mutations` |
| `counters` | For any session and binary feature, split the reference multiset into the affected row and all other rows. Remove its old contribution, delete a zero total, add its new contribution. Exact counts and 0 ≤ feature ≤ total are preserved under that step or no-op, including moves. Requires correct initial counts, trigger execution on actual changes, no numeric overflow, and rollback restoring the snapshot. Does not assume SQLite `REPLACE` has delete semantics for events. | `src/session_stats.rs`, `tests/properties.rs::retries_reassignment_rollback_and_partial_migrations_preserve_counts` |
| `queues` | Removing a positive-size head strictly decreases length and cannot make bytes negative if the head is counted. Any longer suffix of a rejected suffix is also rejected. Thus trimming oldest-first to the first admissible suffix terminates and loses the fewest entries. Positive limits allow the one-record exception. Promoting a waiting job only after allocation preserves waiting + in-flight. Does not imply power-loss durability. | `exam-client-rs/src/monitor/spool.rs` and `exam-client-rs/src/ws_client.rs` (from repository root) |
| `outbox` | Base: empty. Each enabled atomic operation preserves zero or one closing marker matching the reserved frame, and at most two pending images total. Excludes the writer's in-progress message, socket buffers and unbounded ordered controls. Not a proof of wakeup fairness, thread interleavings or losslessness. | `src/ws/outbox.rs::every_short_stall_control_disconnect_and_read_trace_matches_the_model` |
| `archive_lookahead` | Start with zero consumed and forwarded previews. Given an arbitrary prefix of N previews followed by an ordered message, one poll preserves the logical cursor (consumed minus held equals forwarded), forwards at most N previews and holds at most one ordered message. Assumes the save branch is polled first and a rejected item is retained. | `src/ws.rs::drive_connection`, `tests/protocol.rs::binary_previews_pass_blocked_archive_without_early_ack` |
| `deadline` | All signed 64-bit timestamps and unsigned 64-bit intervals fit the widened calculation. With a timestamp and an online publisher the stall condition is strictly beyond three intervals, and also beyond 150 seconds if deduplication is enabled. Interval zero means 15 seconds. | `src/risk.rs::append_session_health_risks`, `tests/properties.rs::screenshot_stall_uses_strict_deadline_with_no_signed_wraparound` |

### Counterexamples and repairs

- **Incorrect alternative:** filtering on both target keys before grouping loses `(user A, device Y)` when the target is `(A, X)`. This would miss a conflict. The two queries never impose each other's key.
- **Incorrect alternative:** a single screenshot with sequence 1 can be replaced with different metadata. Both the count and highest sequence remain 1. The screenshot version changes on replacement. A removal can also leave an event's ID unchanged. The dashboard now replaces changed timeline items and removes deleted burst thumbnails.
- **Intentional exception:** a single 11-byte entry with a 10-byte budget survives trimming if the event limit is positive. The byte budget is not a hard maximum for that record.
- **Fixed:** one waiting job, no in-flight job, sequence allocation returns `None`. Popping first used to discard the job. The client now allocates through `front_mut` before dequeuing.
- **Intentional backpressure:** publish A, finish, publish B, finish, with no intervening read. A already occupies the closing slot, so B can be discarded. Offline controls are retained. This is a preview rule, not an archival screenshot rule.
- **Archive stall:** the old reader waited for persistence before it read the next preview. When it resumed, two buffered previews could reach the same replaceable slot before the writer ran. A naive read-ahead loop that consumes the first non-preview loses a control message even at N = 0. The reader now uses `Peekable::next_if` to leave that message for the outer loop.
- **Fixed:** `now = 0`, `last = i64::MIN` makes subtraction overflow signed 64-bit arithmetic. The stall calculation widens both operands before subtraction.
- **Concrete, outside the solver:** a synchronous refresh inside `load` reached two concurrent loads on the baseline and one after the fix. Installing only an insert trigger also did not imply the delete/update triggers existed. Startup now checks the derived table and all three trigger names and transactionally rebuilds missing components. It does not detect arbitrary modifications to a trigger body or pre-existing bad data when all four objects remain present.

## Executable coverage

| Evidence / regression | Generated or bounded check |
| --- | --- |
| Single-port URL and explicit legacy override (`49d0f11`) | `config.rs`: 288 HTTP(S), IPv4/IPv6/hostname, port, path, WS override and CLI syntax combinations, with serialization keys checked. |
| Lost ACKs, retry, reconnect and reset (`49d0f11`) | `ws_client.rs`: 36 allocation-failure/retry combinations, eight accepted jobs, stale acknowledgements, allocation reuse, shared payload storage and session reset. `protocol.rs`: varied event batches at, below and above 100, repeated IDs, ordering, most recent 50 alerts. |
| Binary preview and quality (`49d0f11`, `04d0022`) | All 65,536 signed wire indices at server, short headers and changed magic/JPEG prefixes; client checks all representable nonnegative indices and fallback. `capture.rs` covers synthetic luma differences and keepalive boundaries; resolution presets and legacy viewer fallback still have example tests. |
| Hot rule updates (`49d0f11`) | `properties.rs`: 16 edits, equivalent case/whitespace/duplicate variants, reopen after each edit. Sequential store updates only. |
| Dashboard rendering and refresh (`a293101`, [重构说明](../../docs/重构说明.md)) | `admin_ui.cjs`: 5 reentrant burst sizes; retains the mocked pagination, transient errors, navigation, lightbox and mobile layout checks. Client `ui.rs`: 42 first-frame sizes. |
| Offline queue and database upgrades ([重构说明](../../docs/重构说明.md)) | `spool.rs`: 240 suffix-limit cases and all 32 five-event ACK masks with varying partial tails. `properties.rs`: 600 seeded mutations/rollbacks checked against fresh row counts, three partial trigger installations and 12 missing-column migrations. |
| Slow reader, FPS and reconnect race ([实时监考压测](../../docs/实时监考压测.md)) | `outbox.rs`: 4,096 six-operation traces against a FIFO model. `admin_ui.cjs`: all 24 orders of three ticket replies and teardown, 25 frame-spacing/lag pairs, and both sides of the stall deadline. The live harness checks separate archival delivery over loopback. |
| Preview during blocked persistence | `protocol.rs` holds a SQLite write transaction across two consecutive LVF1 frames on each publisher transport. A viewer command marks the ordered response queue. After unlock the test checks ACK 0, the heartbeat reply, ACK 1, both database rows and JPEG bytes. `test_live_trace.py` checks shared timestamps, a slow copy, reordered trace records, wrong identities, missing events and diagnostic buffer overrun. |
| Skewed archive | Each of 16 prefixes is checked against a Rust set oracle, including absent, blank, case-sensitive, Unicode and embedded NUL values. `risk.rs` opens an old schema with 10,000 duplicates, then checks both directions with and without conflicts. Each lookup must execute fewer than 500 SQLite VM steps with the bundled driver. |
| Conditional refresh | `protocol.rs` reconstructs the ordinary response across 13 steps with insert, retry, edits, rollback, replacement, moves and cleanup. It also checks cross-session and external writes. `session_stats.rs` interleaves 32 commits from a second connection with snapshot reads, then reopens the DB. `admin_ui.cjs` checks the old response format followed by full, unchanged, screenshots-only and events-only refreshes, including empty arrays. |
| Shared JSON handlers | `admin_json_handlers_preserve_error_order_and_status` sends malformed bodies to 11 routes under four authentication/content-type combinations. It checks 401 before login, then 415 or 400 as appropriate. The existing multi-proctor test covers role restrictions. |

The public issue list for `RET0000/zjtie-ctf-proctor` returned zero entries with `state=all` on 2026-12-27. This leaves private reports and unrecorded failures outside the coverage above.

### Refresh contract

The ordinary detail response always includes both arrays. An opt-in client sends `X-History-Version: initial` for a full response, then echoes the opaque `historyVersion` on the same session. It replaces each returned array, including an empty array, and retains only omitted arrays. A client without its prior history must start again. Session metadata and risk flags are calculated on every request. Responses carry `Cache-Control: no-store`.

The server keeps two random 128-bit markers per viewed session in a connection-local TEMP table, without caching event or image payloads. TEMP triggers invalidate the affected markers on insert, delete and update, including both sides of a move. Removing a session forgets its markers. Other connections' commits change SQLite's data version and conservatively invalidate both arrays. Reopening the database creates fresh markers. Token collisions, data-version wraparound, arbitrary schema changes and unsupported event REPLACE operations are outside the model. A changed array is still read and sent in full.

Unverified: undocumented historical failures, actual hardware/OS integration, macOS runner availability, power failure, long-duration or non-loopback load, arbitrary concurrent edits, and equivalence of every UI and API path. The CI-only changes (`a4a9d98`, `22ace4a`) are not runtime property tests. No test here claims to prove the entire application.

## Windows Release measurements after the skewed archive changes, 2026-12-27

The old binary is `overview-original-1227.exe` (SHA-256 prefix `9e919bef`), the handoff build is `detail-sparse-1227.exe` (`a901ee88`), and the build measured here is preserved as `history-before-live-1227.exe` (`c092b48a`). Each run used one disposable database per workload, old binary first. For each binary, five validation requests precede 21 timed requests. HTTP and response transfer are timed, Python decoding, server startup, index creation and rendering are excluded. Each sampled full response was compared to the validated JSON, including history order. The last column measures a separate opt-in request on the new binary after fetching its full history.

| Full detail workload | Old → new median, ms | Ratio | Old → new P95, ms | Unchanged refresh median, ms |
| --- | ---: | ---: | ---: | ---: |
| Sparse, 200 sessions | 0.394 → 0.270 | 1.5× | 0.517 → 0.284 | 0.241 |
| Sparse, 10,000 | 4.012 → 0.216 | 18.5× | 4.378 → 0.393 | 0.116 |
| Sparse, 100,000 | 47.253 → 0.225 | 210.4× | 48.386 → 0.480 | 0.220 |
| One account, 100,000 devices | 71.179 → 0.177 | 402.8× | 80.115 → 0.788 | 0.131 |
| One device, 100,000 accounts | 72.857 → 0.193 | 377.3× | 79.663 → 0.269 | 0.166 |
| 100,000 identical account/device pairs | 23.071 → 0.198 | 116.3× | 25.019 → 0.309 | 0.152 |
| 200 sessions, selected session with 50,000 events and 12,000 screenshot records | 180.709 → 40.371 | 4.5× | 186.840 → 48.132 | 0.251 |

The first six fixtures contain 50 events and 12 screenshot records for the selected session. The unchanged long-history refresh transferred 724 bytes versus 9,369,818 for the full response, P95 0.493 ms. The 161.2× median ratio applies only to that warm, unchanged refresh versus a new-build full read. In the separate 200-session overview fixture, median list latency went from 1.57 to 0.55 ms and alerts from 0.31 to 0.23 ms. Both JSON comparisons passed. Small sub-millisecond differences vary between runs.

For a narrower comparison with the **handoff build**, a separate run after just the index/query change measured 13.603 → 0.201 ms for one account, 13.348 → 0.204 ms for one device and 25.689 → 0.240 ms for repeated pairs. The two partial covering indexes skip missing devices. A single session uses separate MIN and MAX seeks, while the list still groups the archive. Old single-column indexes remain on upgraded databases. First-open time, extra index space and write cost are excluded from the detail measurements.

Production source totals were 22,280 → 21,942 physical lines (−338, 1.52%). Including tests, totals were 25,877 → 26,426. The counter includes comments and blank lines and excludes top-level Rust test blocks from production. No whole-system 100× or 50% source reduction has been established.

### Live verification of the new build

All runs used 200 simulated publishers, 200 normal viewers, loopback connections, synthetic JPEGs and temporary data. Reports below are in `exam-server-rs/target/load/`. The short runs each exercised 140 reconnects in seven waves. The strict frame check was kept on every run.

| Report | Normal frames received / sent | Archived screenshots | Preview / screenshot ACK P95, ms | Outcome |
| --- | ---: | ---: | ---: | --- |
| `history-soak-1227.json` (360 s, 20 extra slow readers, Chrome) | 143,994 / 143,994 | 4,800 / 4,800 | 5.637 / 95.755 | Pass |
| `history-wave-1227.json` (40 s) | 16,022 / 16,140 | 600 / 600 | 7.843 / 1,016.220 | **Fail**, 118 missing previews |
| `history-wave-retry-1227.json` | 16,140 / 16,140 | 600 / 600 | 8.914 / 91.321 | Pass |
| `history-wave-handoff-1227.json` (handoff binary) | 16,140 / 16,140 | 600 / 600 | 7.785 / 177.442 | Pass |
| `history-wave-confirm-1227.json` | 16,140 / 16,140 | 600 / 600 | 7.710 / 106.436 | Pass |

The soak peaked at 194.06 MiB sampled working set. All 20 slow readers recovered after a 50 s stall. Chrome displayed 697/697 live frames and received 85 detail responses (1 full, 36 events-only, 23 screenshots-only, 25 with neither history). Local Rust tests and lint also ran during part of this soak. The 40 s runs were performed separately.

The failing run's first 50 missing-frame samples span 1.0178–1.1273 s, around the first archive upload burst at 1 s, before reconnects begin at 7.25 s. Only 50 timestamps were saved. The original cause is unresolved. The two successful retries do not establish lossless preview delivery.

### Preview forwarding under archive stalls, 2026-12-27

The new reader polls one save per publisher and continues to handle consecutive binary LVF1 previews. The first other message stays in a one-item lookahead buffer until the save completes. The global limit remains 12 archive workers. ACKs are queued only after file and database success. A heartbeat, another upload, or a legacy JSON preview still waits in order. This makes no guarantee of ACK delivery after a peer closes, or of every preview surviving a slow viewer. No change to wire formats or outbox capacity.

The new protocol test timed out before the change with `viewer stalled behind SQLite write lock: Elapsed(())`. It passes on both ports after the change. All 35 server tests passed in each build mode. The Z3 run produced 11 proofs of model obligations and 7 expected witnesses.

**Diagnostic method.** The optional Cargo feature `live-trace` plus `--trace` records a local loopback fixture. A bounded channel sends timestamps to a background writer. Each JSON report links a compressed TSV containing synthetic candidate indices in place of session and viewer IDs. Compare a preview by candidate, viewer role and LVF1 timestamp, and a screenshot by candidate and sequence. The script checks trace counts and identities and reports all missing normal frames. An absent trace, buffer overrun, missing normal transmission evidence or incomplete archive stage fails the check. The original strict `received == sent` and `pending_frames == 0` checks remain independent.

Durations in `trace.ms` use the same monotonic clock. `permit_wait` covers the semaphore, `worker_wait` includes scheduling and checking the active publisher, `file` includes directory creation, and `db` includes waiting for the shared connection and executing SQLite. `archive` ends just before queuing the ACK. `normal_write` times the binary viewer sink send through completion. It excludes peer receipt. `capture_to_server` is approximate because the driver stamps frames with clamped wall-clock milliseconds. `prior_write_active` samples the preceding binary preview write at the server's read of a missing frame. It does not cover control sends.

**Controlled comparison.** Same 200 publishers and normal viewers, 2 fps, 40 s, 7 waves of 20 reconnects, 600 archived JPEGs per run. Each scenario ran in a fresh directory with no other load run in parallel. The spread group offsets each batch by 0–1,990 ms in 10 ms steps. The hold group acquires `BEGIN IMMEDIATE` on a second connection to the temporary database at approximately 0.9 s and rolls it back after about 1 s without writing rows. This intentionally delays the first archive batch. The hold is a synthetic fault. It does not identify what delayed the original exam simulator.

Reports use `target/load/trace-{before,after}-{case}-1227.json`, with diagnostic binaries `trace-before-1227.exe` (83b5777f) and `trace-after-1227.exe` (ae4075dc). The P95 for the first batch includes all 200 driver ACK latencies. `During save` counts all previews read in their own session's archive interval, across all three batches.

| Case | Received / 16,140, before → after | Live P95, ms | First batch ACK P95, ms | During save |
| --- | ---: | ---: | ---: | ---: |
| burst | 16,140 → 16,140 | 8.132 → 7.894 | 115.388 → 96.329 | 0 → 50 |
| spread | 16,140 → 16,140 | 5.518 → 5.192 | 7.268 → 5.127 | 0 → 17 |
| hold | **15,959** → 16,140 | 9.339 → 8.721 | 1,101.669 → 1,013.206 | 0 → 427 |
| hold-spread | **16,139** → 16,140 | 6.561 → 8.125 | 787.020 → 899.418 | 0 → 92 |

In the pre-change hold run, the server read every preview. All 181 missing timestamps matched replacement of the pending preview. For each of those frames the server read it 0.117–0.777 ms after its session's first ACK marker and replaced it 0.048–0.509 ms after reading it. No preceding binary preview write was active at the time of the read. Normal binary send P95 was 0.321 ms while first-batch permit wait P95 reached 1,050.119 ms. This identifies the mechanism in this run. After the change the maximum delivered preview latency was 108.072 ms versus 1,071.358 ms before. Maximum latency excludes dropped frames.

The final analyzer also checks per-shot stage order and `prior_write_overlap` over the entire read-to-replacement interval. Replaying all nine 40 s traces reproduced the original counts and timing distributions. In one of those 181 cases a write started 8 µs after the frame was read and was still in progress at replacement. The one loss in the hold-spread run was also a pending replacement. Both failed reports and the earlier uninstrumented failures are retained.

**Ordinary Release, tracing compiled out.** `history-before-live-1227.exe` (c092b48a) and `exam-server-rs.exe` (6927e811) ran the same first-write hold. With simultaneous uploads, received frames went from 15,945 to 16,140 and maximum delivered latency from 909.181 to 110.634 ms. ACK P95 remained high at 1,071.651 and 1,082.911 ms. With spread uploads, received frames went from 16,138 to 16,140. The pre-change reports are `stall-plain-before-1227.json` and `spread-stall-plain-before-1227.json`. Post-change files are `plain-after-{hold,hold-spread,burst}-1227.json`. The burst run without a hold also received 16,140 frames (P95 7.589 ms). These are individual runs on one Windows machine.

**Slow-reader control.** `slow-after-hold-1227.json` added `--slow 20 --pause 27` to the diagnostic hold run. The normal viewers received 16,140/16,140 frames. For the 20 additional viewers, 758 writes completed, 922 pending frames were replaced and 60 could not enter an occupied closing slot. Together these account for all 1,740 copies. All slow viewers caught up. The longest binary sink send was 23,927.214 ms for a slow viewer and 3.844 ms for a normal viewer. The pre-existing 90 s write timeout did not fire.

**Browser check.** `trace-after-browser-1227.json` used `--trace --watch 200 --slow 20 --pause 27 --seconds 65 --reconnect 20 --first-db-hold-ms 1000 --browser` with one reconnect wave. Normal viewers received all 25,993 sent frames (7 skipped at the sender during reconnect) with P95 6.937 ms and max 592.792 ms. All 1,000 screenshots matched. Chrome sampled 105 frame events and 105 image loads before navigating away, with no reported errors. Its sampling window ends before teardown. The server recorded 106 additional viewer sends overall.

Using the existing physical-line counter after these changes, production source including the optional diagnostic code is 22,065 lines, down 215 (0.97%) from 22,280. With tests, 25,877 → 26,837. This change addresses a specific stall. Whole-system 100× speed, 50% source reduction and complete formal verification remain open.

### Earlier handoff measurements, 2026-12-27

One warm loopback run per workload, baseline first, not a system-wide speedup. Detail uses five warm-up/validation requests, then 21 timed requests for a single session with 50 events and 12 screenshot records. The two groups for the requested session remain small as unrelated history grows. Times include HTTP and body transfer, not Python JSON decoding, server startup or browser rendering. Each response was checked against parsed JSON, not byte ordering. The overview comparison uses the existing 15-request fixture. Ratios use unrounded samples when available.

| Workload | Median before → after, ms | Change | P95 before → after, ms |
| --- | ---: | ---: | ---: |
| Detail, 200 sessions | 0.634 → 0.308 | 2.1× | 0.839 → 0.449 |
| Detail, 10,000 sessions | 4.608 → 0.232 | 19.9× | 6.070 → 0.596 |
| Detail, 100,000 sessions | 56.717 → 0.147 | 386.9× | 62.686 → 0.234 |
| Overview, 200 sessions, 100,000 events and 100,000 screenshot records | 2.87 → 0.77 | ~3.7× | — |
| Recent alerts, same fixture | 0.28 → 0.26 | near flat | — |

A prior build of the same production changes gave 2.4× / 23.3× / 311.9× for the three detail sizes, overview 3.12 → 0.98 ms, alerts 0.24 → 0.25 ms. Sub-millisecond fluctuations are not reliable evidence of a change in alert latency. Detail still reads all events and screenshots for the selected session; a large history **within** one account, shared installations or many active viewers can cost more. No response cache was introduced.

Final live verification: 200 simulated publishers and viewers, 40 s, seven waves of 20 reconnects; 16,140/16,140 preview frames after draining, 600/600 archived screenshots, 800 events, 140 reconnects and zero failed checks. Live P95 6.434 ms, screenshot ACK P95 87.829 ms. No native screen capture or real exam data. Local report: `exam-server-rs/target/load/verified-final-1227.json`.

## Embedded dashboard and candidate selector, 2026-12-27

The pre-fix loopback test returned HTTP 404 for five imports under `/admin/js/views/`: `admin-forms.js`, `detail-history.js`, `detail-processes.js`, `session-list.js`, and `session-model.js`. The disk-backed mock pages could still load them. The server now derives each route and its embedded source path from one literal. Two checks exercise different paths.

- `protocol.rs::test_admin_static_assets_and_es_modules` starts at the HTTP entry script and follows the dashboard's literal imports, including lazy routes, with a visited set. It checks status, MIME type and equality with the corresponding source. The pattern covers the module syntax used here. Computed imports and general JavaScript parsing are outside its scope.
- `admin_server.cjs` runs the compiled server on loopback with an empty temporary database, then visits the actual pages in Chrome. It requires the loaded script set to match the JS files under `public/admin`. Login, SSE, creation and end of a simulated session, list, detail, proctors, settings, maintenance, logout and all 17 scripts passed on the new ordinary build.

`admin_ui.cjs` also runs `admin_forms.cjs` for duplicate submissions, late responses after navigation and read-only controls. `candidate_switcher.cjs` checks order, labels, selection, navigation with escaped IDs, removal of the current session and empty lists. It tests node identity after unchanged and heartbeat-only updates. The selector now reuses each option at its sorted position, updates changed labels and values and adjusts length and selection. The two navigation handlers read the current options.

| Synthetic rows | Replaced options per heartbeat, before → after | Median synchronous update, ms, before → after |
| ---: | ---: | ---: |
| 200 | 200 → 0 | 0.36 → 0.03 |
| 2,000 | 2,000 → 0 | 3.40 → 0.35 |

These Chrome timings are the median of 15 batches after three warm-up batches, divided by 10 or 2 updates per batch, respectively. They exclude fixture creation, network traffic, painting and initial population. A separate run measured 0.55 → 0.04 ms and 4.70 → 0.45 ms. Only behavior and node reuse are asserted. To compare the same two implementations locally, pass the saved earlier `detail.js` as the optional argument to `node exam-server-rs/tests/candidate_switcher.cjs`.

## Reproduce from the repository root

Historical paths above describe the original benchmark machine. The source distribution excludes all server data, reports and comparison executables. Current builds share the root `Cargo.lock` and `target/`. Supply a previously saved baseline in `baseline/` only for the optional comparisons.

```powershell
$env:CARGO_TARGET_DIR = Join-Path (Get-Location) 'target/recheck'
$env:TMPDIR = (New-Item -ItemType Directory -Force -Path (Join-Path $env:CARGO_TARGET_DIR 'tmp')).FullName
$env:TEMP = $env:TMPDIR
$env:TMP = $env:TMPDIR
cargo test --locked --offline --workspace
node exam-server-rs/tests/admin_ui.cjs
python -B exam-server-rs/tests/prove_invariants.py
python -B exam-server-rs/tests/test_live_trace.py -v
cargo build --release --locked --offline -p exam-server-rs
$after = Join-Path $env:CARGO_TARGET_DIR 'release/exam-server-rs.exe'
node exam-server-rs/tests/admin_server.cjs $after
python -B exam-server-rs/tests/benchmark_live.py $after target/load/recheck.json --watch 200 --repeat-reconnect --reconnect 20 --seconds 40
python -B exam-server-rs/tests/benchmark_live.py $after target/load/recheck-soak.json --watch 200 --slow 20 --pause 50 --seconds 360 --browser
```

Optional comparisons with your own pre-change server and source tree:

```powershell
$before = 'baseline/exam-server-rs.exe'
python -B exam-server-rs/tests/benchmark_detail.py $before $after --refresh
python -B exam-server-rs/tests/benchmark_overview.py $before $after
python -B exam-server-rs/tests/source_lines.py baseline/source .
```

To reproduce the diagnostic groups, use new report paths to preserve previous failures. The final build command restores the ordinary executable. Omit `--trace` when using it.

```powershell
cargo build --release --locked --offline -p exam-server-rs --features live-trace
$trace = Join-Path $env:CARGO_TARGET_DIR 'release/exam-server-rs.exe'
$tag = Get-Date -Format 'yyyyMMdd-HHmmss'
foreach ($hold in 0,1000) {
    foreach ($spread in 0,2000) {
        $report = "target/load/$tag-hold$hold-spread$spread.json"
        python -B exam-server-rs/tests/benchmark_live.py $trace $report --watch 200 --repeat-reconnect --reconnect 20 --seconds 40 --trace --first-db-hold-ms $hold --shot-spread-ms $spread
        Write-Output "$report exit $LASTEXITCODE"
    }
}
cargo build --release --locked --offline -p exam-server-rs
```

`--offline` assumes an existing Cargo cache. The two live Windows device tests are opt-in and ignored by default. The UI test needs Chrome and Playwright resolvable by Node. The live harness needs Python 3.11+, aiohttp, Pillow and psutil. The local baseline executable is an ignored build artifact, not part of Git. Save an equivalent pre-change Release build before rebuilding on another machine. Both benchmark executables run with disposable databases and random test credentials. Do not use an active exam folder.
