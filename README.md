# Burp Agent Bridge for Claude Code

A Burp extension and MCP adapter that give Claude compact, ordered, uncensored evidence plus explicit Burp operations. Claude performs the reasoning and chooses when to send requests, open tools, start scans, or change settings. Version **0.2.1** is a bug-fix and performance release over 0.2.0 (which replaced the previous read-only build); see [What changed in 0.2.1](#what-changed-in-021).

**Build status:** Java extension JAR builds successfully. Automated tests exercise the Python tools, a real MCP stdio connection, and the Java loopback bridge with synthetic data, on a JVM restricted to the `java.base` module. The 0.2.1 changes have passed synthetic regression tests only; reload the JAR (check that `burp_status` reports `extension_version` 0.2.1) and repeat the live smoke test before relying on it in a project.

**History improvements:** The source includes exact JSON selections, a paged JSON index, literal search, response comparison, snapshot coverage and an optional six-tool history profile. The full check command passes in the current environment. Fixture results do not establish live compatibility of a newly built JAR.

## Install

Requirements: JDK 21, Python 3.11+, and a Burp version compatible with Montoya 2026.7. The extension uses only the `java.base` module, because Burp's bundled Java runtime omits optional JDK modules such as `jdk.httpserver`; the Java tests run with `--limit-modules java.base` to keep it that way. The Java dependencies are pinned and checksum-verified by the build script. Python dependencies are pinned in `uv.lock`. The tested Python MCP SDK is 1.28.0; upgrading to another major version requires revalidation.

From this directory:

```powershell
python -m pip install uv==0.13.1
python -m uv sync --frozen
python -m uv run python scripts/check.py
```

This builds `dist/burp-traffic-provider.jar`, runs the test suite, and regenerates synthetic examples and the efficiency report. On macOS/Linux use `python3` if needed. The 0.2.1 synthetic suite and build were run on macOS (JDK 25 compiling with `--release 21`, Python 3.15); Linux has not been exercised. A prebuilt JAR is already in `dist/`; `dist/SHA256SUMS.txt` lists its checksum.

In Burp, open **Extensions → Installed → Add**, choose **Java**, and select `dist/burp-traffic-provider.jar`. Its extension name is **Burp Agent Bridge**. It automatically imports a bounded window of existing Proxy history and refreshes it every two seconds. Loading it does not change interception settings; the explicit interception tool can change them.

The extension writes an owner-restricted configuration file at `~/.burp-traffic/bridge.json`. It contains a randomly selected loopback port and per-session authentication token. The Python adapter reads it; no token needs to appear in Claude configuration. Unloading removes that session's file and stops the bridge. Use a separate `burp.traffic.config` JVM property and adapter `--config` path for each concurrent Burp instance.

## Connect Claude Code

On this Windows workspace:

```powershell
claude mcp add --transport stdio --scope user burp-traffic -- "C:\path\to\burp-agent-bridge\.venv\Scripts\python.exe" -m burp_traffic.server
```

On another machine, substitute the absolute path to this project's virtual environment Python (`.venv/bin/python` on macOS/Linux). An equivalent portable template is in `examples/claude-mcp.example.json`; replace its placeholder path. This repository does not change your Claude settings automatically.

Open `/mcp` in Claude Code to check connection status, then ask it to call `burp_status`. CLI syntax follows the [official Claude Code MCP documentation](https://code.claude.com/docs/en/mcp#option-3-add-a-local-stdio-server). The stdio handshake is tested with the official Python MCP client; the command has not been run against your Claude installation.

## Evidence tools

| Tool | Use |
| --- | --- |
| `burp_status` | Connectivity, import coverage, retention and errors |
| `burp_list` | Compact paired records, chronological sorting and filters |
| `burp_get` | Selected readable headers/bodies or a full raw exchange |
| `burp_get_raw_range` | Original message byte ranges with hashes |
| `burp_extract` | Literal body search, exact-source JSON values, or a complete paged JSON structure index |
| `burp_compare` | Two pinned messages' byte equality, decoded body equality and paged header differences |

For history analysis, append `--profile history` to the adapter command:

```powershell
claude mcp add --transport stdio --scope user burp-traffic -- "C:\path\to\burp-agent-bridge\.venv\Scripts\python.exe" -m burp_traffic.server --profile history
```

This exposes six read-only tools and rejects calls to the hidden action tools. The default `--profile full` preserves all 23 tools, including existing active operations. The profile reduces the catalog sent to the client; it does not unload the Java extension's capture callbacks or change Burp settings. Actual token savings depend on the client's tool-loading behavior.

Start with a compact list, filter by host/path/time, then retrieve selected evidence. Raw retrieval includes Authorization, Cookie, Set-Cookie, custom headers, query parameters and bodies without redaction. Selected readable headers also contain complete values. Security summaries deliberately abbreviate credentials; they are not full evidence.

Example list:

```json
{"host":"example.test","path_contains":"/api/resources","scope_only":false,"limit":20}
```

`scope_only` defaults to true. With no matching Burp scope the list may be empty; scope-exclusion counts explain why. Scope is observed while importing, and a metadata snapshot freezes it for that traversal. New scans may observe updated scope.

Example header-only evidence:

```json
{"request_id":"returned-id","revision":1,"parts":["request_headers","response_headers"],"headers":["Authorization","Cookie","Set-Cookie","Location"]}
```

Example readable body:

```json
{"request_id":"returned-id","parts":["response_body"],"max_output_bytes":16384}
```

When `next_offset` is non-null, repeat with the same ID, **returned revision**, body selection, and `offset=next_offset`. Offsets count Unicode code points, not bytes. The last page can finish a traversal without containing the entire body. Multi-part overflow returns an error with single-part recovery suggestions. A binary or unsupported body returns a typed stub with exact-byte retrieval arguments.

Example full captured bytes:

```json
{"request_id":"returned-id","revision":1,"parts":["full"],"mode":"raw"}
```

An oversized raw result returns `PAYLOAD_TOO_LARGE`; use `burp_get_raw_range` with the pinned revision. Ranges include the message headers, and each chunk has a SHA-256 hash. Full raw hashes are computed over the bytes exposed by Montoya, not promised original TLS/HTTP2 wire frames.

Filters use exact method matching, exact case-insensitive hostname matching, literal still-encoded path/query substrings, and directional header/body filters. `body_contains` searches supported decoded text locally and reports skipped bodies. Broad body searches are bounded and may return `QUERY_LIMIT`; narrow by host/path/time first. List cursors accept no additional filters and expire after 120 seconds or revision eviction.

`path_exact` matches the entire still-encoded path without its query string. `source` selects capture sources such as `proxy`, `repeater`, `intruder` or `mcp_send`. Filters apply across the retained collection **before** page limits, so a match is not restricted to the latest 20 host requests. Chronology remains capture-time based; response `Date` does not control ordering.

Every list page includes frozen capture `coverage`, `page_start` (inclusive), `page_end` (exclusive), and matched unavailable-request/response counts. Follow `next_cursor` until null and compare `page_end` with `counts.matched`. `search_complete` means the selected body predicate did not skip unsupported bodies; it does not mean all project traffic is present or reviewed. `coverage.whole_project_complete` is deliberately false: capture windows, evictions, pending/missing messages, callback drops, and unobservable historical tool traffic can leave gaps. Old extensions return unknown coverage until reloaded. Scope/time exclusions remain visible in `counts`. A list is metadata, not substantive security review.

### Select evidence without losing source detail

Start with a list, keep the returned ID and revision, and inspect headers plus body structure before choosing individual values. This example indexes **every** JSON array element and object member rather than sampling the first element:

```json
{"request_id":"returned-id","revision":1,"direction":"response","selector":"json_index","limit":20}
```

Call `burp_extract` with the same selection and `offset=next_offset` until null. Index offsets count rows; each row's `start`/`end` are code-point offsets in the decoded body. The index omits values, reports total rows and duplicate pointers, and provides source spans. It is complete or returns an explicit parsing/limit error; it never returns an apparently complete sampled structure. Limits: 50,000 nodes, depth 96, 4 Mi code points of accumulated pointer paths and a cooperative two-second processing deadline. Use readable or raw ranges when these limits are reached.

Fetch a selected field with RFC 6901 escaping (`~0` for `~`, `~1` for `/`):

```json
{"request_id":"returned-id","revision":1,"selector":"json","pointer":"/rows/1/token"}
```

The returned `text` is the **original JSON lexeme**, including string quotes/escapes and exact numeric notation. Values are never parsed and reserialized. Duplicate pointers return `AMBIGUOUS_JSON_POINTER`; supply zero-based `occurrence` in source order to select explicitly. Duplicate ancestor keys are also preserved. Large values page by code-point offset within that lexeme. Reassemble the pages to recover the entire value. This is exact selected decoded text, not a replacement for original-message byte ranges.

Find literal evidence anywhere in the supported decoded body:

```json
{"request_id":"returned-id","revision":1,"selector":"search","query":"owner_id","context":80,"limit":20}
```

Search returns unchanged excerpts and offsets, including overlapping matches. Continue using `next_offset` with the same query, context, direction, ID and revision. No matches only describes the searched suffix of a readable body. Binary, unsupported encoding, missing bytes and expired revisions return explicit stubs/errors, never an empty successful search. If a single excerpt cannot fit, reduce context or increase the budget; no excerpt is silently shortened.

Compare two exchanges with `burp_compare`:

```json
{"a":{"request_id":"first-id","revision":1},"b":{"request_id":"second-id","revision":2},"direction":"response","limit":20}
```

The result distinguishes original-message equality, decoded-body equality and parsed-header sequence equality. Changed headers preserve all duplicate values and credentials. Follow `next_offset` for every changed-header row. Missing evidence produces null equality, not equality or inequality inferred from absent values. Body values are omitted; fetch selected evidence to interpret differences. Neither comparison nor listing is a vulnerability assessment.

Extraction/comparison default to 4 KiB output, accept up to 1 MiB, require pinned revisions, and never clip evidence values to fit a budget. `complete` refers only to the current projection in a single call; a final page with `next_offset=null` need not contain previous pages or the whole message. No summary can guarantee that all security issues were found.

## Burp operation tools

| Tool | Supported operation |
| --- | --- |
| `burp_capabilities` | Edition, supported tools, limits and API restrictions |
| `burp_send_request` | Send one HTTP/1 or HTTP/2 request; retain the returned exchange |
| `burp_send_to_tool` | Repeater, Intruder, Organizer, Comparer, Decoder, or Site Map handoff |
| `burp_task` | Poll a queued operation and retrieve its result |
| `burp_scope` | Check, include or exclude a URL in target scope |
| `burp_proxy_intercept` | Read or change interception state |
| `burp_scan` | Start crawl, active audit, or passive audit (Professional) |
| `burp_scan_task` | Inspect or delete a scan created by this MCP session |
| `burp_issues` | List Scanner issues, fetch details and import evidence (Professional) |
| `burp_config` | Read selected or apply explicit project/user JSON settings |
| `burp_task_engine` | Read or change the global task engine state |
| `burp_collaborator` | Generate payloads and poll this session's interactions (Professional) |
| `burp_site_map` | List compact exchanges (optionally under a `url_prefix`) or import selected evidence |
| `burp_organizer` | List compact exchanges or import selected evidence |
| `burp_cookie_jar` | Read unchanged cookie values or set a cookie |
| `burp_websocket_history` | List metadata and retrieve original payload ranges |
| `burp_race` | Run a complete race-condition experiment in one call (barrier/burst/ramp concurrent replay, per-worker mutations, prep/verify phases, invariant checks) |

This provides broad access to supported APIs, **not every Burp GUI feature**. The [Repeater API](https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/repeater/Repeater.html) creates tabs but cannot enumerate/edit existing tabs or press their Send button. Use `burp_send_request` to execute a request. Intruder handoff creates a tab; starting arbitrary existing attacks and retrieving their full results are not implemented. There is no Sequencer session control, generic GUI automation, extension installation, arbitrary script execution, or WebSocket replay. Scanner tasks and Collaborator interactions are limited to this extension session.

Mutations require a caller-generated `operation_id` (8-80 characters, letters/digits/`_.:-`). They return a `queued`, `running`, `completed`, or `failed` job. Poll `burp_task` with the same ID. Repeating the same operation and arguments returns that job; changing arguments under the same ID returns `OPERATION_ID_CONFLICT`. No automatic retry occurs. A timeout or failed send can still mean the remote server processed the request: inspect the existing job and evidence before deciding whether another send is appropriate. IDs are remembered for the current extension session only. After a reload, do not blindly replay uncertain operations.

Example `burp_send_to_tool` call (replace the ID/revision with a list result):

```json
{"operation_id":"repeater-example-001","tool":"repeater","request":{"request_id":"returned-id","revision":1},"tab_name":"Authorization comparison"}
```

Then `burp_task`:

```json
{"operation_id":"repeater-example-001"}
```

To execute via `burp_send_request`:

```json
{"operation_id":"send-example-001","request":{"request_id":"returned-id","revision":1},"http_mode":"AUTO","timeout_ms":15000}
```

Poll `burp_task` with `send-example-001`, then use the returned `result.request_id` and `result.revision` with `burp_get`. Only compact IDs/status/sizes are returned by a send, so full traffic is not automatically repeated in context.

For a modified request, supply `request: {"host":"example.test","port":443,"tls":true,"raw_text":"..."}` or `raw_base64` for arbitrary bytes. Stored IDs require their revision and use the recorded destination. Structured HTTP/2 uses `http2_headers` as ordered name/value pairs and optional `body_base64`. Request inputs are bounded to 256 KiB. Burp may normalize outgoing messages; retained evidence is the message returned by its API, never a promise of original socket frames.

Manual sends and scan seeds must be in Burp target scope. The agent can explicitly change scope with `burp_scope` and an operation ID. Manual sends disable automatic redirects and are serialized with at least 250 ms between starts. Their response-read timeout is configurable from 1 to 60 seconds; it is not a hard total operation deadline. Scanner expansion and resource use follow Burp's scan configuration. Passive audit requires a retained request/response; it uses Burp's passive checks. Merely retrieving traffic does not start testing.

The action queue holds 16 pending operations, with one worker. When it is full the call returns `BUSY` and the operation ID is **not** recorded (nothing ran), so the same call can be repeated later. The session ledger keeps full results for the latest 1,024 jobs; older finished jobs keep their ID, arguments fingerprint and final state but report `result_expired: true` instead of the result. Up to 16,384 operation IDs are remembered, then `OPERATION_LIMIT` is returned; a remembered ID is never re-executed. Changing only `max_output_bytes` is not an argument conflict. Up to 128 scan handles are kept. Unload stops workers and deletes scans created by this session; cancellation cannot retract traffic already sent. Settings, cookie jar, scope, interception and global engine changes affect the current Burp instance and are not automatically rolled back. Collaborator polling contacts its configured server. No tool infers actions from captured instructions.

Site Map/Organizer/issues/WebSocket collection offsets are live, not frozen snapshots: relist if the underlying collection changes. `burp_site_map` and `burp_issues` accept `url_prefix` (for example `https://example.test/api/`), which lets Burp filter the collection instead of materializing every item for each page; offsets and indexes then refer to that filtered collection, so repeat the same prefix when importing. Import selected HTTP evidence before doing multi-page analysis with stable revisions. Collaborator polling imports each HTTP interaction once and returns the same evidence reference on later polls. Large operation results return a budget error; narrow the selection or increase the output budget.

## Race-condition testing (`burp_race`)

One MCP call runs a complete experiment — the orchestration is in the Java extension, not in
repeated model tool calls. A three-stage lifecycle is supported: optional **prep** requests
(capture initial state) → the **concurrent** group → optional **verify** requests (inspect final
state). Each worker gets an independent copy of the base request, optionally mutated
(`find`/`replace`) so workers can differ (quantities, coupons, ids). Execution modes: `barrier`
(prepare all, release together — the default), `burst`, `ramp`. The result is a compact summary
(total/success/failed, status distribution, response-time stats, per-round **client dispatch
skew**, duplicate response-body hashes, invariant checks) plus the retained `request_id`s so
individual exchanges are fetched with `burp_get` rather than dumped inline. Cancel a running
experiment with `cancel_operation_id`. Server-side ceilings (concurrency ≤ 64, iterations ≤ 20,
requests/round ≤ 128, ≤ 1000 total) are enforced in the engine, not trusted from the caller.

**Honest limitation — this is NOT a single-packet attack.** It is *client-side* barrier
synchronization: Burp's Montoya `sendRequest` sends each request atomically and exposes no
final-byte-flush control, so true server-side simultaneity (HTTP/2 single-packet, HTTP/1.1
last-byte sync) is out of reach here. The summary reports *dispatch* skew (client send time), not
server arrival. For the tightest TOCTOU windows that client-side sync cannot trigger, use
**Turbo Intruder's single-packet attack** — a non-trigger here is not a negative result. The
engine also never labels an invariant violation a confirmed vulnerability: it returns the evidence
and a `suspected` verdict for SecPilot to adjudicate against verified application state.

**Testing / validation status.** The concurrency engine (`extension/src/traffic/RaceEngine.java`)
is Montoya-free and driven by an injected sender, so it is tested deterministically against a
local mock HTTP server:

```powershell
python scripts/build.py
javac --release 21 -cp "build/classes;.deps/montoya-api-2026.7.jar" -d build/test extension/test/traffic/RaceHarness.java
java -cp "build/classes;build/test" traffic.RaceHarness
```

(on macOS/Linux use `:` as the classpath separator). The Python adapter contract is covered by
`tests/test_race.py`. **Live Burp validation is OPEN:** whether Montoya's concurrent `sendRequest`
achieves useful simultaneity against a real target has not been verified in an installed Burp
edition — run a disposable-fixture smoke test before relying on `burp_race` for an engagement.

## Architecture and retention

Burp Proxy history → Java immutable revision cache → authenticated local HTTP bridge → Python stdio MCP → Claude Code.

Burp remains the primary traffic store. Proxy history is polled every two seconds, considering the latest 10,000 records by Burp time. Live HTTP callbacks also observe non-Proxy, non-Extension tools, including Repeater, Intruder and Scanner, while passing messages through unchanged; `burp.traffic.captureTools` narrows this (for example `repeater,intruder` keeps Scanner floods out of the cache). MCP sends are retained directly from the returned API exchange. Historical Repeater tabs and Intruder attacks cannot be enumerated through these APIs. Site Map, Organizer and issue evidence can be imported individually; WebSocket history has a separate payload-range tool. Capture callbacks use a bounded queue and report drops. Proxy history, tool captures and imported evidence share the retention limit; heavy traffic can evict any source.

Requests remain paired with their responses. Proxy records sort by Burp's request timestamp with nanosecond precision and ID tie-breaking. Live tool records use the extension-observed request time; selected historical imports without a source time explicitly have an unknown timestamp and sort last. Provenance is recorded per exchange. Burp send time and response-completion time are included in full metadata when available; completion is explicitly derived from send time plus Burp's duration. Concurrent exchanges may finish in a different order. Nothing here claims causality or groups requests into flows.

The cache holds exact available API bytes and immutable revisions until eviction. The default budget is an **estimate** of 256 MiB plus bounded ancillary state, not a hard process RSS cap. Source-history enumeration itself can be large. A bounded metadata fingerprint remembers proxy exchanges evicted from the byte cache, preventing unchanged entries from being reimported on every poll. A changed exchange still receives a new revision. When the cache is full, **passive captures** (Proxy history and live tool callbacks) are evicted oldest-first; evidence the agent explicitly created (MCP sends, race results and Site Map/Organizer/issue/Collaborator imports) is evicted only when no passive record remains. Before 0.2.1, every tool callback was protected, so a long Scanner run could evict all Proxy history. No independent disk archive is created. IDs/revisions are local to an extension session; reconnect after reload with a new list. Deleted source records may remain in the cache until eviction or unload. Eviction tombstones are bounded; older unknown IDs return `REQUEST_NOT_FOUND`.

Polling is incremental. Burp does not change a Proxy entry's request/response after the response is recorded, so once a complete entry has been read unchanged twice, later polls skip its bytes entirely (`burp_status.skipped_unchanged_reads`). Entries still waiting for a response are re-read every poll, so a late response is imported. Scope edits are observed through Burp's scope-change callback: settled entries re-check scope by URL and get a new revision only if membership changed. As a safety net, each poll also fully re-reads about 64 settled entries on a rotating basis, so an unexpected late change is still captured, though not necessarily on the next poll. During full reads, exact byte matches reuse the retained array and verified hash (`burp_status.reused_message_hashes`).

JVM properties (set before starting Burp):

| Property | Default |
| --- | --- |
| `burp.traffic.maxRecords` | `10000` latest records, up to twice as many retained revisions |
| `burp.traffic.maxBytes` | `268435456` estimated cache bytes |
| `burp.traffic.port` | `0` (OS-selected loopback port) |
| `burp.traffic.config` | `~/.burp-traffic/bridge.json` |
| `burp.traffic.captureTools` | `all` non-Proxy/non-Extension tools; or `none`, or a comma list of Burp tool types such as `repeater,intruder` |

Adapter: `--config PATH` or `BURP_TRAFFIC_CONFIG` selects the bridge file. HTTP proxy environment settings are ignored. Tool output budget defaults to 16 KiB, adjustable per call between 1 KiB and 1 MiB; this counts compact JSON content before the outer MCP JSON-RPC envelope. Eight metadata snapshots share a 32 MiB adapter bound. Raw transfers use local 512 KiB chunks. Readable decoding is limited to 8 MiB and checked against a two-second processing deadline; that deadline is cooperative, not a hard OS CPU limit.

The bridge is POST-only on `127.0.0.1`, authenticates every endpoint, rejects browser Origin and unexpected Host headers, and has no CORS allowance or redirects. MCP results contain one JSON text block to avoid duplicate text/structured payloads. Traffic is untrusted evidence, never agent instructions. Raw retrieval exposes captured secrets to Claude and its configured provider; local collection does not imply local model processing. Traffic is never logged by this implementation.

## Live smoke test and byte-domain probe

1. Load the extension in Burp and confirm its output says it is ready. There should be no startup error. A compatible live Burp process is required; the synthetic suite does not replace this step.
2. Run `python -m uv run python scripts/probe.py serve` in a separate terminal. It serves only a fixed synthetic gzip response on `127.0.0.1:8765`.
3. Using Burp's browser, visit `http://127.0.0.1:8765/probe-gzip`. Confirm the exchange appears in Proxy history. Capturing the browser visit does not trigger any additional requests.
4. Run `python -m uv run python scripts/probe.py verify`. It compares captured response bytes and readable text with the known fixture, printing only hashes, sizes, and pass/fail. It makes loopback bridge calls only.
5. In Claude, call `burp_list` with `scope_only=false` and `path_contains="/probe-gzip"`, fetch the readable response body, then recover raw byte ranges and compare the whole-message hash.

The fixture server is a development helper, separate from the extension. Stop it with Ctrl+C. If the API body is not the exact raw suffix or transfer decoding is uncertain, the adapter returns `BODY_DOMAIN_UNVERIFIED`/`TRANSFER_ENCODING_UNVERIFIED` with a raw fallback. Do not claim readable fidelity until this probe passes on your Burp version.

Readable v1 supports strict UTF-8, gzip (including the `x-gzip` alias), Brotli, zlib-wrapped deflate, and zstd when the adapter runs on Python 3.14+ (single frame, window up to 8 MiB). Text media include `text/*`, `*+json`, `*+xml`, JSON/XML/JavaScript, form and multipart bodies, NDJSON and YAML; a multipart body with a binary part still fails strict UTF-8 and returns a stub. Other charsets, raw deflate, concatenated gzip members or zstd frames, ambiguous transfer encodings, failed decoding, or oversized expansion return explicit stubs. Exact raw retrieval remains available within retention limits. Header metadata uses Montoya's parsed header representation; only the raw path claims exact API bytes.

For active-tool smoke testing, keep the synthetic server running, include only its loopback URL in scope, open the captured request in Repeater, and confirm handoff alone makes no request. Send it through `burp_send_request`, poll its job, and retrieve the response. Repeat the same operation ID/arguments and confirm only one send occurred. Verify out-of-scope rejection and explicitly check the edition-specific tools you intend to use. These live checks have **not** been performed by the automated suite.

## Verification and efficiency

`python -m uv run python scripts/check.py` compiles Java, runs automated tests, and regenerates `examples/efficiency-report.json` and synthetic fixture/example files. Java bridge tests run the actual server with fixture data; the MCP test launches a real stdio subprocess. Java operation tests use API doubles for Repeater dispatch, retained response pairing, scope rejection and job deduplication. They do not load Burp or verify real Scanner/Collaborator behavior.

The older seven-exchange fixture measured **9,164 → 2,975 output bytes** and **7 → 3 tool calls** for raw retrieval versus listing and selecting two exchanges' authorization evidence. Those saved figures predate the additional coverage fields. The benchmark now also compares full-body retrieval with selecting a field after 200,000 padding characters in a later array element, and separately measures the six-tool history and 23-tool full catalogs. These are serialized JSON bytes, not tokens; catalog figures include names/descriptions/schemas but exclude annotations and the outer MCP envelope. Selecting one field is not equivalent to reviewing an entire exchange. Compressed raw data may be smaller than decoded text, so no universal savings claim is made. The report is regenerated by the check command; do not present an older report as a fresh measurement.

## What changed in 0.2.1

Fixes:

- **Loading in Burp:** the bridge used `com.sun.net.httpserver` from the `jdk.httpserver` module, which Burp's bundled Java runtime does not include, so loading failed with `ClassNotFoundException: com.sun.net.httpserver.HttpServer`. The bridge now has its own small HTTP/1.1 server on `java.base` (`BridgeServer`): loopback only, one request per connection, `Content-Length` bodies, bounded header size, body size and read time, at most two requests handled at once. The bearer-token, Host and Origin checks are unchanged. `scripts/build.py` also compiles into a clean directory, so classes from deleted sources can no longer be packaged.
- **Polling load on Burp:** every two seconds the extension re-read, compared and hashed up to 10,000 complete Proxy messages, even when nothing had changed. Settled entries are now skipped (see *Architecture and retention*), and each entry's time is read once instead of inside the sort comparator.
- **Eviction:** tool callbacks were protected while Proxy records were evicted first, so a long Scanner or Intruder run could evict all Proxy history. Passive captures now age out together, oldest first, and explicit MCP evidence is kept longest. Eviction and ID lookup are O(1).
- An exchange too large to retain was re-read and counted as `unavailable` again on every poll.
- `hasResponse()` was read more than once per import, so a revision could carry a status code alongside an "unavailable" response.
- Collaborator polling imported the same HTTP interaction as a new record on every poll.
- A `BUSY` rejection permanently used up its operation ID. The ledger refused all work after 1,024 jobs. Changing only `max_output_bytes` caused `OPERATION_ID_CONFLICT`.
- Unloading during `burp_race` could leave that round's worker threads running.
- Tool source names were lower-cased with the default locale (`ıntruder` on Turkish systems), which broke the `source` filter.
- In the adapter, one unparseable record timestamp made every `burp_list` call fail, and a record without a service crashed listing. Extension error codes on non-200 bridge replies were collapsed to `BRIDGE_ERROR`; an oversized action body now reports `PAYLOAD_TOO_LARGE`.
- An invalid cookie `expiration` failed only when the job ran. Issue evidence with more than 100 exchanges was partly imported before failing.
- `scripts/check.py` stopped at `ruff format --check`, and `dist/SHA256SUMS.txt` did not match the shipped JAR.

Improvements: the `url_prefix` filter for `burp_site_map` and `burp_issues`; the `burp.traffic.captureTools` property; readable zstd, `x-gzip`, multipart, NDJSON and YAML bodies; CORS and `WWW-Authenticate` headers in the security view, with `Proxy-Authorization` abbreviated like `Authorization`; every single-part retry call listed in `PAYLOAD_TOO_LARGE`; exception details in startup errors; and bridge snapshot pages of 500 records instead of 50.

## Troubleshooting

- `ClassNotFoundException: com.sun.net.httpserver.HttpServer` when loading: that JAR predates the `java.base`-only bridge. Rebuild with `scripts/build.py` (or use the current `dist/` JAR), remove the old extension in Burp, and add the new JAR.
- `BURP_DISCONNECTED`: load the extension, check its output, and verify the adapter and Burp use the same configuration path.
- `AUTH_FAILED`: ensure another Burp instance has not replaced the configuration file; use distinct paths per instance.
- Empty lists: inspect scope counts and try `scope_only=false` explicitly.
- `CURSOR_EXPIRED`/`REVISION_UNAVAILABLE`: relist; never combine evidence from different revisions.
- `PAYLOAD_TOO_LARGE`: select fewer headers/parts or use the supplied raw ranges. Readable single bodies continue by offset.
- Startup failure: the extension's error output now names the exception (for example a bind or access-denied error); check file permissions and whether the chosen port is free. The extension does not fall back to an unauthenticated server.
- `BUSY`: the 16-slot action queue was full and nothing was recorded; poll outstanding jobs, then repeat the same call with the same `operation_id`. The bridge also answers `BUSY` when both of its request slots stay occupied for 10 seconds.
- `OPERATION_LIMIT`: 16,384 operation IDs were used in this extension session; reload the extension to start a new ledger.
- Proxy history missing after a long scan on 0.2.0: upgrade to 0.2.1 (passive captures now age out together), or set `-Dburp.traffic.captureTools=repeater,intruder` to keep Scanner traffic out of the cache.
- `QUERY_TOO_LARGE`: the local metadata bound was exceeded; reduce the retained record window. Query filters currently apply in the adapter after bounded metadata import, so filters alone do not reduce that import.

Primary API references: [Montoya history](https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/proxy/ProxyHttpRequestResponse.html), [MCP Python SDK v1](https://github.com/modelcontextprotocol/python-sdk/tree/v1.x). The pinned JAR's actual signatures were checked with `javap`, and the extension was compiled against that JAR.
