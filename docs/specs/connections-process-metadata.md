# Spec: Report the owning process of a flow in `/connections` metadata

Status: proposed. Line numbers are from the tree on 2026-11-28 and will drift — trust the
symbol names.

Motivating consumer: Satelite (a Tauri Clash-API client, `satelite-proxy`) aggregates traffic
per process. With meow as its `mihomo` core every row collapses into one `(unknown)` bucket,
while the same build under sing-box or Go mihomo attributes correctly.

## Motivation

meow already knows which app owns a local flow — it looks it up on a dedicated thread and uses
it to file the traffic ledger. The knowledge just never reaches the API.

Verified on macOS 15.8.3 against a live meow (`bin/mihomo` = `Meow Meta 0.30.0`) with TUN +
fake-IP, Satelite as the control plane:

```
GET /connections          → 17/17 entries with "process": "", "processPath": "", "uid": null
GET /traffic/ledger?by=app → aria2c ↓9.4 GB, "Microsoft Edge" ↓534 MB, opencode, ssh, nsurlsessiond…
```

So the lookup runs and succeeds; only the publish is missing. Three independent gaps:

1. **The result is published only to the ledger.** `app_lookup::submit` hands the answer to
   `ConnCounters::resolve_app` (`crates/meow-tunnel/src/statistics.rs:211`), which stores it in
   `LedgerTag.app: OnceLock<SmolStr>`. `GET /connections` serializes
   `ConnectionInfo.metadata: Arc<Metadata>` (`statistics.rs:310-336`) and never looks at the
   counters' app.
2. **The lookup is gated on the ledger.** The socket to look up is produced inside
   `LedgerTag::new` (`statistics.rs:118-160`), which returns `None` when the ledger is off
   (`traffic_ledger::enabled()` at `:123`, default `false` —
   `meow-common/src/traffic_ledger/mod.rs:311`) or when the flow has no leaf policy (`route()?`
   at `:152`). Turn the ledger off and no process lookup happens anywhere, even for PROCESS-NAME
   rules that need it.
3. **Metadata is immutable once published.** The entry holds `Arc<Metadata>`; the rule path does
   fill the fields — `match_engine::maybe_enrich_with_process_async` (`match_engine.rs:241`) →
   `enriched_with_process` (`match_engine.rs:271`) — but deliberately only into a local copy:
   *"the enriched copy is used for matching only, so tracked connection metadata stays
   byte-identical to the eager path"* (`crates/meow-tunnel/src/tunnel.rs:634-640`). A config with
   PROCESS rules therefore still shows nothing in the API.

Related gap: `find-process-mode` (`off` / `strict` / `always`) has no parser and no reader — the
string appears only in borrowed mihomo fixtures that meow accepts and ignores
(`crates/meow-app/tests/fixtures/realworld_clash_meta.yaml:54`,
`realworld_clash_meta_verbatim.yaml:45`,
`crates/meow-tunnel/tests/fixtures/memleak_ech_pressure_config.yaml:72`).
`docs/gap-analysis.md:280` lists the knob, `docs/mihomo-api-compatibility.md:37` says it is
unavailable over `GET/PATCH /configs`. Satelite emits `find-process-mode: strict` from its
`find_process` setting and meow ignores it, so the user-facing toggle is inert.

## Scope

- `GET /connections` (HTTP snapshot **and** WS interval mode), `GET /connections/{id}`, and the
  closed-entry view report `metadata.process`, `metadata.processPath`, `metadata.uid` for every
  flow whose owner is a socket on this host: TUN, redirect, tproxy, and loopback/mLAN clients of
  a listener.
- Scope is what `/connections` tracks today. `docs/mihomo-api-compatibility.md:27` records that
  **UDP sessions are not tracked there**, so this is TCP-only for the API side; the traffic ledger
  keeps its own UDP handling (`LedgerTag.udp`) untouched.
- Resolution stays off the flow's path: no flow ever waits for a socket scan, and no scan ever
  runs on a Tokio worker (issue #515, `process_lookup.rs:91-100`).
- The lookup trigger is decoupled from the traffic ledger: the ledger can be off and the API
  still names the app.
- Documented wire shape for the three fields, so other consumers and future meow code stop
  guessing (§Wire contract).

## Non-goals

- Do not make PROCESS-NAME / PROCESS-PATH / UID rules change semantics. Their laziness
  (`rule_ir.rs:373`, `needs_process_lookup`) stays as designed; this spec adds a *publisher*,
  not a new matcher.
- Do not restructure `Metadata` into interior-mutable fields (see Alternatives).
- Do not touch `/traffic/ledger`'s shape, filters or retention.
- Do not implement Android package-name resolution here; `enable_inbound_process_info`
  (`process_lookup.rs:43`) already covers embedders that name the owner before dispatch.
- Do not copy sing-box's display quirk into these fields (next section).

## Wire contract

The three fields, as consumers read them:

| Field        | meow today | Required value                                                |
|--------------|------------|---------------------------------------------------------------|
| `process`    | `""`       | basename of the executable (`filepath.Base(path)`); Android package name when an inbound supplies it |
| `processPath`| `""`       | full executable path, **no decorations**                      |
| `uid`        | `null`     | real uid as a number, `null` when unknown                     |

Two compatibility facts that must not regress:

- **Never append the user to the path.** sing-box renders
  `experimental/clashapi/connections.go:74` as `path + " (" + UserName + ")"`, which puts a
  username *inside* the path string and so splits one binary into several rows for any consumer
  that groups by path (measured in Satelite's store: `/Users/xiang/.local/bin/opencode (xiang)`,
  `/System/.../apsd (root)`). Satelite has to strip that suffix defensively; meow must never add
  one, so a meow-sourced path needs no stripping at all.
- **Keep the keys present with empty values** when the owner is unknown (today's shape, and what
  mihomo does). Panels do `metadata.process || ''`; a missing key is a needless difference from
  mihomo. Satelite's reader accepts either (`#[serde(default)]` + `deserialize_stringish`), so
  this rule is about other consumers.

`sourceIP` / `sourcePort` must keep reporting the client-side socket endpoint unchanged: consumers
may fall back to their own lookup, and meow's lookup already depends on that pair.

## Internal design sketch

### 1. Decide the lookup demand where the connection is registered

`ConnCounters::filed` (`statistics.rs:181`) currently derives both the ledger tag and the
lookup socket from `LedgerTag::new`. Split them:

- `LedgerTag::new` keeps only the ledger concern (host, route, owed, epoch).
- The socket to resolve comes from `app_lookup::local_socket(metadata)`
  (`crates/meow-tunnel/src/app_lookup.rs:39-53`), which already encodes the right demand:
  `PROCESS_LOOKUP_SUPPORTED` for the platform, `src_port != 0`, and loopback-or-
  `ConnType::{Tun,Redir,TProxy}`. The lookup thread's `LocalAddresses::contains` filter
  (`app_lookup.rs:72`) stays as the second gate, so a LAN client behind a gateway listener
  never triggers a scan.

### 2. Publish from the lookup thread

The `meow-app-lookup` thread is a plain `std::thread` with a bounded `sync_channel(QUEUE)` where
`QUEUE = 1024` (`app_lookup.rs:23`, `submit`/`start` at `:136-175`) — the scan is already off the
runtime there, and it is the natural place to publish. `submit` needs one more argument pair so
the thread can find the entry: the `ConnectionKey` (`crates/meow-tunnel/src/tcp.rs:37`:
`Api(Uuid)` / `Headless` — currently module-private, so widen it to `pub(crate)`, both files are
in `meow-tunnel`) and an `Arc<Statistics>` (`Tunnel::statistics()` already returns
`&Arc<Statistics>`, `tunnel.rs:1373`).

On a hit:

```rust
// app_lookup thread, after find_process returns Some(info)
stats.publish_connection_app(key, local, &info); // new, idempotent
counters.resolve_app(info.name.clone().into());  // unchanged: feeds the ledger
```

`Statistics::publish_connection_app` (new):

- `Api(uuid)` → `self.connections.get_mut(&uuid)` and replace the metadata:
  `info.metadata = Arc::new(enriched_with_process(&info.metadata, local, info))`.
  Take the `ProcessInfo` by clone (name + path + uid) rather than moving it, so the ledger still
  gets its own copy.
- If the flow already left the live table, patch the closed entry too so `GET
  /connections/{id}` agrees with what the live view said before close. That store is a
  `Mutex<VecDeque<ClosedConnection>>` bounded by `RECENTLY_CLOSED_CAPACITY` (256) and it **only
  keeps flows that recorded notes** (`remember_closed`, `statistics.rs:701-714`, early-returns
  when `counters.notes.is_none()`), so the patch is a bounded linear scan under that mutex and is
  simply unavailable for note-less flows — document that, don't pretend it always works. If
  neither store holds the flow, do nothing.
- `Headless` → no-op (there is no API entry; `begin_headless_connection` is deliberately
  entry-free).
- Never overwrite an owner that is already there: reuse the existing guard
  `if !metadata.process.is_empty() { return None }` from `maybe_enrich_with_process`. Android and
  any future inbound that names the flow itself keeps priority.

Share one fill implementation between the two paths: `enriched_with_process` is private in
`match_engine.rs:271`. Promote it (or a thin wrapper) to `pub(crate)` in a place both
`match_engine` and `app_lookup` can use, so the API copy and the match copy can never drift.

### 3. Ordering and races

- The entry is inserted **before** dial (meow registers early so an in-flight dial is
  cancellable — see the `connection_chain` comment in `tcp.rs`), so a live flow can be snapshotted
  with empty process fields and a later tick with them filled. That is expected and must be
  documented as such: consumers that account per snapshot will attribute the first instants to
  "no app". Do not "fix" it by delaying registration.
- `get_mut` on the DashMap serializes against the `/connections` view's shard read guards, so a
  reader sees either the old or the new `Arc<Metadata>`, never a torn one. Do not mutate
  `Metadata` in place.
- The queue is bounded (`QUEUE = 1024`); a full queue already resolves to "no app"
  (`resolve_app(SmolStr::default())`). Keep that property and keep publishing "no app" as a
  no-op on the metadata side — do not write empty strings over empty strings.
- A `DELETE /connections/{id}` cancellation racing the publish must not resurrect a closed
  entry; patching is a value swap inside an existing entry, so it is safe, but a test should pin
  the no-panic behaviour (see test plan).

### 4. Cost

- Per resolved flow: one `Metadata` clone + one `Arc` allocation, on the setup path, once. The
  relay hot loop and `ConnCounters` keep their current shape; the ledger tag does not grow.
  `crates/meow-tunnel/tests/alloc_count_test.rs:320` (`track_connection_alloc_count`) may need a
  revised budget — say so in the PR rather than loosening the assertion silently.
- The scan itself is unchanged: one thread, so a burst of N flows costs one core (macOS walks the
  pcb table; Linux keeps its TTL socket-table cache). Do not add a second lookup path.
- Re-measure bulk throughput with `bench.sh` before/after; the expected delta is noise, since
  nothing moved onto the copy path.

### 5. `find-process-mode` (recommended, separable)

Parse it where `traffic_ledger` is parsed (`crates/meow-config/src/raw.rs:261-264`, `:770-800`)
and store the effective mode in a static in `meow-common` next to `process_lookup`
(same pattern as `traffic_ledger::set_enabled`). It decides the *eager* demand:

| Value    | Behaviour                                                                  |
|----------|---------------------------------------------------------------------------|
| `strict` | default; look up only flows whose source is this host (today's `local_socket` + `LocalAddresses` gate) |
| `always` | look up every flow, dropping the local-address filter (gateway hosts: mostly misses, mihomo parity) |
| `off`    | no eager lookup at all; `/connections` keeps empty fields and `by=app` reports no app names |

Rules stay independent: a PROCESS-NAME rule still triggers the lazy enrichment for matching,
whether or not the eager publish is on — that is how `rule_ir.rs:373` works today. Note the
explicit consequence in the docs: `off` also degrades the traffic ledger's per-app rows, because
it is the same lookup.

If this lands, also export the key through `GET/PATCH /configs` and update
`docs/mihomo-api-compatibility.md:37` (it currently lists `find-process-mode` as unavailable) and
`docs/gap-analysis.md:280`.

## Alternatives considered

- **Scan synchronously when the inbound accepts.** Rejected: `find_process` is a full table walk
  costing milliseconds on busy hosts (issue #515) and would put it in front of first byte.
- **Make `process` / `process_path` / `uid` `OnceLock` fields inside `Metadata`.** One true source,
  but every rule reader and every `Metadata` clone changes shape, `Metadata` grows, and the
  hot-path size assumptions in `statistics.rs` need re-auditing. Not worth it for a publish.
- **Add a meow-only field outside `metadata`** (e.g. `app` on the connection object). Cheapest,
  but every existing Clash consumer — Satelite included — reads `metadata.process`; an extension
  field is invisible to them.

## Acceptance criteria

1. On Linux and macOS, with TUN (or a loopback client of the mixed listener) and the traffic
   ledger **off**, `GET /connections` reports a non-empty `process` **and** `processPath` for a
   flow started by the test process itself, within one snapshot tick of the flow opening.
2. `processPath` contains no ` (` suffix and round-trips to a real executable path.
3. `GET /connections/{id}` agrees with the live entry, including after the flow closed (only for
   flows that record notes — see §2 step 2).
4. A flow whose source is another host (gateway case) produces **no** scan: assert through the
   existing lookup-thread filter, not by timing.
5. `find-process-mode: off` (if implemented) yields empty fields; `strict`/absent yields the
   behaviour of 1; PROCESS-NAME rules keep matching in all three modes.
6. Ledger output unchanged: `GET /traffic/ledger?by=app` still names the same apps as before.
7. Throughput and setup-path allocation within the budgets in §Cost; `cargo clippy --all-targets`
   clean.

## Test plan (starting point — qa owns final shape)

- `crates/meow-tunnel/src/match_engine.rs` tests already have `current_process_name()` and the
  sync/async equivalence checks (`:341`, `:375`); reuse them for the shared fill helper.
- `crates/meow-api/tests/api_test.rs`:
  - extend `get_connections_entry_has_camel_case_shape` (`:4901`) and
    `get_connections_metadata_always_carries_dscp` (`:4956`) to also assert the three app fields;
  - new: drive a flow with the `live_connection` helper (`:5081`) from a client in the test
    process, then assert `metadata.processPath` ends with the test binary's basename and
    `metadata.process` is non-empty;
  - new: `GET /connections/{id}` after close reports the same values as the last live snapshot;
  - new: close the flow **before** resolution lands (submit with a full/slow lookup queue or an
    immediate `DELETE /connections/{id}`, cf. `:4455`) — expect 200/204, no panic, no resurrection;
  - new (if the knob lands): `find-process-mode: off` keeps `""`.
- Platform gating in tests: assert on Linux and macOS; on Windows either assert the `GetExtended*Table`
  path (`process_lookup.rs:563+`) or `#[ignore]` with a note.
- Negative scan guard: count lookups (a test counter in `app_lookup` or a `tracing` assertion) and
  assert zero for a remote source address.
- Config parse: the borrowed mihomo fixtures already carry `find-process-mode: strict`
  (`crates/meow-app/tests/fixtures/realworld_clash_meta.yaml:54`), so a parser for the knob must
  keep loading them; add one rejected-value case (`find-process-mode: bogus`).
- Manual consumer check (Satelite; its dev `external-controller` is `127.0.0.1:19090`):

  ```bash
  curl -s http://127.0.0.1:19090/connections \
    | jq '.connections[].metadata | {host, network, process, processPath, uid}'
  ```

  Every entry from this host must carry a `processPath`. Then Satelite's 连接 → 统计 tab shows
  per-process rows instead of `(unknown)` and keeps `Σ进程 == Σ目标地址`.

## Implementation checklist (for engineer handoff)

1. Promote `enriched_with_process` to a shared helper; no semantic change to the match path.
2. Move the lookup demand out of `LedgerTag::new` into `ConnCounters::filed` /
   `track_connection_with_counters`; thread `ConnectionKey` + `Arc<Statistics>` into
   `app_lookup::submit`.
3. Add `Statistics::publish_connection_app` (live entry, then closed entry; `Headless` no-op).
4. Ledger behaviour unchanged — `resolve_app` still the only writer of `LedgerTag.app`.
5. Optional: `find-process-mode` parse + static + `/configs` export.
6. Docs: `docs/mihomo-api-compatibility.md` (`GET /connections` row ~:27, `/configs` row ~:37),
   `docs/gap-analysis.md` (:280), `docs/migration-from-go-mihomo.md` (~:709 PROCESS section),
   `CHANGELOG.md`.
7. Re-run: `cargo test --lib`, `cargo test -p meow-api --test api_test`,
   `cargo test -p meow-tunnel --test alloc_count_test`, `cargo clippy --all-targets`, `bench.sh`.
