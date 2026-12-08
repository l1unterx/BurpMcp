package traffic;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpMessage;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.http.handler.*;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import com.google.gson.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.*;
import java.security.*;
import java.time.*;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

/** Burp evidence cache plus explicit supported Montoya actions. */
public final class TrafficExtension implements BurpExtension {
    static final String VERSION = "0.2.1";
    static final Gson JSON = new GsonBuilder().serializeNulls().disableHtmlEscaping().create();
    /** Unchanged full reads a complete Proxy entry needs before polls stop re-reading its bytes. */
    static final int SETTLE_READS = 2;
    /** Settled Proxy entries fully re-read per poll, rolling through the window to catch late changes. */
    static final int VERIFY_PER_POLL = 64;
    /** Records per bridge snapshot page; each page is also capped near 1 MiB. */
    static final int SNAPSHOT_PAGE = 500;
    final String session = UUID.randomUUID().toString();
    final LinkedHashMap<String, Record> revisions = new LinkedHashMap<>();
    // Eviction queues. Passive captures (Proxy history, live tool callbacks) age out oldest-first.
    // Evidence the agent explicitly created (MCP sends, imports) is evicted only when nothing passive remains.
    final LinkedHashMap<String, Record> passiveOrder = new LinkedHashMap<>();
    final LinkedHashMap<String, Record> pinnedOrder = new LinkedHashMap<>();
    final Map<Integer, Record> latest = new HashMap<>();
    final Map<String, Record> latestById = new HashMap<>();
    // Last observed state of each Proxy entry in the window, including entries the byte budget evicted,
    // so a poll neither reimports unchanged entries nor re-reads settled ones.
    final LinkedHashMap<Integer, Seen> seenProxy = new LinkedHashMap<>();
    final LinkedHashSet<String> evicted = new LinkedHashSet<>();   // record IDs whose latest revision was evicted
    final Map<String, Snapshot> snapshots = new LinkedHashMap<>();
    final long maxBytes = setting("burp.traffic.maxBytes", 268435456L, 1048576L, 2147483648L);
    final int maxRecords = (int) setting("burp.traffic.maxRecords", 10000, 1, 100000);
    final Set<ToolType> capturedTools = toolSetting("burp.traffic.captureTools");
    final AtomicInteger scopeGeneration = new AtomicInteger();
    long bytes, evictionCount, unavailableCount, scanErrors, skippedUnchangedReads;
    volatile long historyCount;
    long pollCount;   // history-reader thread only
    volatile boolean imported, closed;
    volatile String lastScan;
    MontoyaApi api;
    BridgeServer server;
    ScheduledExecutorService scanner;
    String token;
    Path config;
    BurpActions actions;
    ExecutorService captureWorker;
    final LinkedHashMap<String,Integer> eventIds = new LinkedHashMap<>();
    int externalSequence, revisionSequence;
    long captureDrops, reusedMessageHashes;

    static long setting(String key, long fallback, long min, long max) {
        long value;
        try { value = Long.parseLong(System.getProperty(key, Long.toString(fallback)).trim()); }
        catch (NumberFormatException e) { throw new IllegalArgumentException("Invalid configuration: " + key); }
        if (value < min || value > max) throw new IllegalArgumentException("Invalid configuration: " + key);
        return value;
    }
    /** Tools whose live HTTP traffic is captured: "all" (default), "none", or a comma list such as "repeater,intruder". */
    static Set<ToolType> toolSetting(String key) {
        EnumSet<ToolType> eligible = EnumSet.complementOf(EnumSet.of(ToolType.PROXY, ToolType.EXTENSIONS));
        String value = System.getProperty(key, "all").trim();
        if (value.equalsIgnoreCase("all")) return Collections.unmodifiableSet(eligible);
        EnumSet<ToolType> selected = EnumSet.noneOf(ToolType.class);
        if (value.equalsIgnoreCase("none")) return Collections.unmodifiableSet(selected);
        for (String name : value.split(",")) {
            ToolType tool;
            try { tool = ToolType.valueOf(name.trim().toUpperCase(Locale.ROOT)); }
            catch (IllegalArgumentException e) { throw new IllegalArgumentException("Invalid configuration: " + key); }
            if (!eligible.contains(tool)) throw new IllegalArgumentException("Invalid configuration: " + key);
            selected.add(tool);
        }
        return Collections.unmodifiableSet(selected);
    }
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName("Burp Agent Bridge");
        try {
            config = Path.of(System.getProperty("burp.traffic.config", Path.of(System.getProperty("user.home"), ".burp-traffic", "bridge.json").toString()));
            startBridge();
            registerToolCapture();
            // Scope edits bump a generation counter, so settled Proxy entries re-check scope without byte reads.
            api.scope().registerScopeChangeHandler(change -> scopeGeneration.incrementAndGet());
            api.extension().registerUnloadingHandler(this::close);
            scanner = Executors.newSingleThreadScheduledExecutor(r -> { Thread t = new Thread(r, "traffic-history-reader"); t.setDaemon(true); return t; });
            scanner.scheduleWithFixedDelay(this::refresh, 0, 2, TimeUnit.SECONDS);
            api.logging().logToOutput("Burp Agent Bridge " + VERSION + " ready; bridge configuration: " + config);
        } catch (Exception e) {
            close();
            // Exception type and message only (paths, ports); never tokens or traffic.
            api.logging().logToError("Traffic provider startup failed (" + e.getClass().getSimpleName()
                + (e.getMessage() == null ? "" : ": " + e.getMessage()) + "); check configuration path, permissions, and port availability.");
        }
    }
    record HistoryEntry(ProxyHttpRequestResponse item, Instant time, int id) {}
    void refresh() {
        if (closed) return;
        try {
            var history = api.proxy().history();
            historyCount = history.size();
            // Read each entry's time once, not inside the comparator (that was O(n log n) calls into Burp).
            List<HistoryEntry> ordered = new ArrayList<>(history.size());
            for (var h : history) ordered.add(new HistoryEntry(h, safe(() -> h.time().toInstant()), h.id()));
            ordered.sort(Comparator.comparing(HistoryEntry::time, Comparator.nullsFirst(Comparator.naturalOrder())).thenComparingInt(HistoryEntry::id));
            // Bound imported working set. All Burp-retained history is considered; retain the newest window.
            int start = Math.max(0, ordered.size() - maxRecords), window = ordered.size() - start;
            // Rolling verification: each poll fully re-reads about VERIFY_PER_POLL settled entries.
            int period = Math.max(1, (window + VERIFY_PER_POLL - 1) / VERIFY_PER_POLL);
            int phase = (int) (pollCount++ % period);
            Set<Integer> ids = new HashSet<>();
            for (int i = start; i < ordered.size() && !closed; i++) {
                HistoryEntry entry = ordered.get(i);
                ids.add(entry.id());
                try { ingest(entry.item(), Math.floorMod(entry.id(), period) == phase); } catch (Exception e) { synchronized(this) { scanErrors++; } }
            }
            if (closed) return;
            synchronized (this) { seenProxy.keySet().retainAll(ids); }
            imported = true;
            lastScan = Instant.now().toString();
        } catch (Exception e) { synchronized(this) { scanErrors++; } }
    }
    static <T> T safe(Supplier<T> action) { try { return action.get(); } catch (Exception e) { return null; } }
    static String sha(byte[] data) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data)); }
        catch (GeneralSecurityException e) { throw new IllegalStateException(e); }
    }
    static final class Message {
        byte[] raw;
        JsonObject meta;
        boolean reusedHash;
        Message(HttpMessage message, long limit) {
            this(message, limit, null);
        }
        Message(HttpMessage message, long limit, Message previous) {
            meta = new JsonObject();
            if (message == null) { meta.addProperty("state", "unavailable"); return; }
            var array = message.toByteArray();
            meta.addProperty("length", array.length());
            if (array.length() > limit) { meta.addProperty("state", "unavailable"); meta.addProperty("reason", "RECORD_TOO_LARGE"); return; }
            raw = array.getBytes();
            reusedHash = previous != null && previous.raw != null && Arrays.equals(raw, previous.raw);
            if (reusedHash) raw = previous.raw;
            meta.addProperty("state", "available");
            meta.addProperty("sha256", reusedHash ? previous.meta.get("sha256").getAsString() : sha(raw));
            meta.addProperty("protocol", safe(message::httpVersion));
            Integer offset = safe(message::bodyOffset);
            meta.addProperty("body_offset", offset);
            byte[] body = safe(() -> message.body().getBytes());
            // Range comparison: no temporary copy of the body suffix.
            boolean same = offset != null && offset >= 0 && offset <= raw.length && body != null
                && Arrays.equals(body, 0, body.length, raw, offset, raw.length);
            meta.addProperty("api_body_matches_raw_suffix", same);
            meta.addProperty("api_body_length", body == null ? null : body.length);
            boolean reuseBodyHash = reusedHash && same
                && previous.meta.has("api_body_matches_raw_suffix")
                && previous.meta.get("api_body_matches_raw_suffix").getAsBoolean()
                && Objects.equals(meta.get("body_offset"), previous.meta.get("body_offset"));
            meta.addProperty("api_body_sha256", body == null ? null : reuseBodyHash
                ? previous.meta.get("api_body_sha256").getAsString() : sha(body));
            JsonArray headers = new JsonArray();
            var hs = safe(message::headers);
            if (hs != null) for (var h : hs) { JsonArray pair = new JsonArray(); pair.add(h.name()); pair.add(h.value()); headers.add(pair); }
            meta.add("headers", hs == null ? JsonNull.INSTANCE : headers);
        }
        Message(byte[] raw, JsonObject meta) { this.raw = raw; this.meta = meta; }
    }
    static final class Record {
        String id; int revision, sourceId; long weight;
        boolean pinned;   // explicitly requested evidence: evicted after passive captures
        Message request, response;
        JsonObject meta;
    }
    /** Cheap identity of the last observed state of one Proxy history entry. */
    static final class Seen {
        final JsonObject fingerprint;
        final boolean complete;
        final String timestamp, url;
        final Boolean inScope;
        int stableReads, scopeGeneration;
        Seen(JsonObject fingerprint, boolean complete, int scopeGeneration) {
            this.fingerprint = fingerprint; this.complete = complete; this.scopeGeneration = scopeGeneration;
            timestamp = text(fingerprint, "timestamp"); url = text(fingerprint, "url");
            JsonElement scope = fingerprint.get("in_scope");
            inScope = scope == null || scope.isJsonNull() ? null : scope.getAsBoolean();
        }
    }
    static String text(JsonObject o, String key) { JsonElement v = o.get(key); return v == null || v.isJsonNull() ? null : v.getAsString(); }
    static JsonElement service(HttpService svc) {
        if (svc == null) return JsonNull.INSTANCE;
        JsonObject service = new JsonObject(); service.addProperty("host", svc.host()); service.addProperty("port", svc.port()); service.addProperty("scheme", svc.secure() ? "https" : "http");
        return service;
    }
    static long weight(Record r) {
        return (r.request.raw == null ? 0 : r.request.raw.length) + (r.response.raw == null ? 0 : r.response.raw.length)
            + JSON.toJson(r.meta).getBytes(StandardCharsets.UTF_8).length * 2L + 512;
    }
    void ingest(ProxyHttpRequestResponse h) { ingest(h, false); }
    /**
     * Import one Proxy history entry. Burp does not change a recorded request/response pair, so a complete
     * entry that has settled is skipped without reading its bytes unless scope changed or rolling
     * verification ({@code verify}) selects it. Entries still waiting for a response are re-read every poll.
     */
    void ingest(ProxyHttpRequestResponse h, boolean verify) {
        int sourceId = h.id();
        boolean hasResponse = h.hasResponse();
        var time = safe(h::time);
        String timestamp = time == null ? null : time.format(DateTimeFormatter.ISO_OFFSET_DATE_TIME);
        int generation = scopeGeneration.get();
        Seen seen; Record previous;
        synchronized (this) { seen = seenProxy.get(sourceId); previous = latest.get(sourceId); }
        if (!verify && seen != null && seen.complete && hasResponse && seen.stableReads >= SETTLE_READS
                && Objects.equals(seen.timestamp, timestamp)) {
            Boolean inScope = seen.scopeGeneration == generation ? seen.inScope
                : seen.url == null || api == null ? null : safe(() -> api.scope().isInScope(seen.url));
            if (Objects.equals(inScope, seen.inScope)) {
                synchronized (this) { seen.scopeGeneration = generation; skippedUnchangedReads++; }
                return;
            }
        }
        HttpRequest req = h.finalRequest();
        // Read the response once: hasResponse() can change between calls while Burp records it.
        HttpResponse resp = hasResponse ? h.originalResponse() : null;
        Message request = new Message(req, maxBytes / 2, previous == null ? null : previous.request);
        Message response = new Message(resp, maxBytes / 2, previous == null ? null : previous.response);
        Record r = new Record(); r.sourceId = sourceId; r.id = session + ":" + sourceId;
        r.request = request; r.response = response;
        JsonObject m = r.meta = new JsonObject();
        m.addProperty("id", r.id); m.addProperty("source_id", sourceId);
        m.addProperty("capture_stage", "proxy_final_request_original_response");
        m.addProperty("timestamp_source", "burp_proxy_received");
        m.addProperty("timestamp", timestamp);
        m.addProperty("timezone", time == null ? null : time.getZone().toString());
        m.addProperty("method", safe(req::method)); m.addProperty("path", safe(req::path));
        m.addProperty("url", safe(req::url)); m.addProperty("in_scope", safe(req::isInScope));
        m.add("service", service(safe(h::httpService)));
        m.addProperty("status", resp == null ? null : safe(() -> (int) resp.statusCode()));
        var timing = safe(h::timingData);
        var sent = timing == null ? null : safe(timing::timeRequestSent);
        var duration = timing == null ? null : safe(timing::timeBetweenRequestSentAndEndOfResponse);
        m.addProperty("request_sent_at", sent == null ? null : sent.format(DateTimeFormatter.ISO_OFFSET_DATE_TIME));
        m.addProperty("response_completed_at", sent == null || duration == null ? null : sent.plus(duration).format(DateTimeFormatter.ISO_OFFSET_DATE_TIME));
        m.addProperty("duration_ms", duration == null ? null : duration.toNanos() / 1000000.0);
        m.addProperty("response_completion_source", "derived_from_burp_send_time_and_duration");
        m.add("request", request.meta); m.add("response", response.meta);
        boolean complete = resp != null;
        synchronized(this) {
            if (closed) return;
            reusedMessageHashes += (request.reusedHash ? 1 : 0) + (response.reusedHash ? 1 : 0);
            Record old = latest.get(sourceId);
            Seen current = seenProxy.get(sourceId);
            boolean unchanged = current != null ? m.equals(current.fingerprint)
                : old != null && old.meta.equals(mWithRevision(m, old.revision));
            if (unchanged) {
                if (current == null) current = remember(sourceId, m.deepCopy(), complete, generation);
                current.scopeGeneration = generation;
                if (current.complete) current.stableReads++;
                return;
            }
            JsonObject fingerprint = m.deepCopy();
            // Revisions are global monotonic numbers, never reused even after eviction.
            r.revision = ++revisionSequence; m.addProperty("revision", r.revision);
            r.weight = weight(r);
            // Remember even an unretainable entry, so it is counted once instead of on every poll.
            remember(sourceId, fingerprint, complete, generation);
            if (r.weight > maxBytes) { unavailableCount++; return; }
            put(r);
        }
    }
    Seen remember(int sourceId, JsonObject fingerprint, boolean complete, int generation) {
        Seen seen = new Seen(fingerprint, complete, generation);
        seenProxy.put(sourceId, seen);
        while (seenProxy.size() > maxRecords) seenProxy.remove(seenProxy.keySet().iterator().next());
        return seen;
    }
    synchronized Record findRecord(String id,int revision) {
        Record r=revisions.get(id+"@"+revision);
        if(r==null)throw new BurpActions.Failure("REVISION_UNAVAILABLE");
        return r;
    }
    synchronized boolean retained(String id, int revision) { return revisions.containsKey(id + "@" + revision); }
    JsonObject retainExchange(HttpRequest request,HttpResponse response,String source,Instant observed,Instant completed,String identity) {
        if(request==null)throw new BurpActions.Failure("RAW_BYTES_UNAVAILABLE");
        Record r=new Record();r.request=new Message(request,maxBytes/2);r.response=new Message(response,maxBytes/2);
        // Live tool callbacks carry an identity; MCP sends and explicit imports do not and are pinned.
        r.pinned=identity==null;
        JsonObject m=r.meta=new JsonObject();
        m.addProperty("capture_stage",source.equals("mcp_send")?"burp_send_returned_api_bytes":"http_api_"+source);
        m.addProperty("source",source);m.addProperty("timestamp_source",observed==null?"unavailable":"extension_observed_request");
        m.addProperty("timestamp",observed==null?null:observed.toString());m.addProperty("timezone",observed==null?null:"UTC");
        m.addProperty("method",safe(request::method));m.addProperty("path",safe(request::path));m.addProperty("url",safe(request::url));m.addProperty("in_scope",safe(request::isInScope));
        m.add("service",service(safe(request::httpService)));
        Integer status=response==null?null:safe(()->(int)response.statusCode());
        m.addProperty("status",status);
        m.addProperty("response_completed_at",completed==null?null:completed.toString());m.addProperty("response_completion_source",completed==null?null:"extension_observed_response");
        m.add("request",r.request.meta);m.add("response",r.response.meta);
        synchronized(this) {
            if(closed)throw new BurpActions.Failure("EXTENSION_UNLOADED");
            Integer existing=identity==null?null:eventIds.get(identity);
            r.sourceId=existing==null?--externalSequence:existing;
            if(identity!=null) {eventIds.put(identity,r.sourceId);while(eventIds.size()>maxRecords*2)eventIds.remove(eventIds.keySet().iterator().next());}
            r.id=session+":tool:"+(-r.sourceId);
            Record old=latest.get(r.sourceId);
            if(old!=null && observed==null) {m.add("timestamp",old.meta.get("timestamp"));m.add("timestamp_source",old.meta.get("timestamp_source"));m.add("timezone",old.meta.get("timezone"));}
            if(response==null&&identity!=null)r.response.meta.addProperty("state","pending");
            r.revision=++revisionSequence;m.addProperty("id",r.id);m.addProperty("source_id",r.sourceId);m.addProperty("revision",r.revision);
            r.weight=weight(r);
            if(r.weight>maxBytes)throw new BurpActions.Failure("RECORD_TOO_LARGE");put(r);
            JsonObject out=new JsonObject();out.addProperty("request_id",r.id);out.addProperty("revision",r.revision);out.addProperty("status",status);out.addProperty("request_size",r.request.raw==null?null:r.request.raw.length);out.addProperty("response_size",r.response.raw==null?null:r.response.raw.length);return out;
        }
    }
    void registerToolCapture() {
        captureWorker=new ThreadPoolExecutor(1,1,0,TimeUnit.SECONDS,new ArrayBlockingQueue<>(128),r->{Thread t=new Thread(r,"burp-tool-capture");t.setDaemon(true);return t;},new ThreadPoolExecutor.AbortPolicy());
        if(capturedTools.isEmpty())return;   // nothing to observe: stay out of Burp's HTTP pipeline entirely
        api.http().registerHttpHandler(new burp.api.montoya.http.handler.HttpHandler() {
            public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent request) {
                ToolType tool=request.toolSource().toolType();
                if(capturedTools.contains(tool)) {
                    // Locale.ROOT: a default-locale lowercase turns INTRUDER into "ıntruder" on Turkish systems.
                    Instant observed=Instant.now();String source=tool.name().toLowerCase(Locale.ROOT);String key=source+":"+request.messageId();
                    capture(()->retainExchange(request,null,source,observed,null,key));
                }
                return RequestToBeSentAction.continueWith(request);
            }
            public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived response) {
                ToolType tool=response.toolSource().toolType();
                if(capturedTools.contains(tool)) {
                    Instant observed=Instant.now();String source=tool.name().toLowerCase(Locale.ROOT);String key=source+":"+response.messageId();
                    capture(()->retainExchange(response.initiatingRequest(),response,source,null,observed,key));
                }
                return ResponseReceivedAction.continueWith(response);
            }
        });
    }
    void capture(Runnable job) {
        if(closed)return;
        try {captureWorker.execute(()->{try{job.run();}catch(Exception e){synchronized(this){captureDrops++;}}});}
        catch(RejectedExecutionException e){synchronized(this){captureDrops++;}}
    }
    static JsonObject mWithRevision(JsonObject m, int revision) { JsonObject copy = m.deepCopy(); copy.addProperty("revision", revision); return copy; }
    synchronized void put(Record r) {
        String key = r.id + "@" + r.revision;
        revisions.put(key, r); (r.pinned ? pinnedOrder : passiveOrder).put(key, r);
        latest.put(r.sourceId, r); latestById.put(r.id, r); bytes += r.weight;
        while (bytes > maxBytes || revisions.size() > maxRecords * 2 || latest.size() > maxRecords) {
            // Oldest passive capture first, so a Scanner/Intruder flood ages out like Proxy history instead of
            // displacing it, and explicit MCP evidence survives both. O(1) per eviction.
            var queue = passiveOrder.isEmpty() ? pinnedOrder : passiveOrder;
            var it = queue.entrySet().iterator(); var entry = it.next(); it.remove();
            revisions.remove(entry.getKey());
            Record removed = entry.getValue(); bytes -= removed.weight;
            if (latest.get(removed.sourceId) == removed) {
                latest.remove(removed.sourceId); latestById.remove(removed.id);
                evicted.remove(removed.id); evicted.add(removed.id);
            }
            evictionCount++;
            while (evicted.size() > maxRecords * 2) evicted.remove(evicted.iterator().next());
        }
    }
    record Snapshot(List<String> keys, long expires, JsonObject coverage) {}
    JsonObject coverage() {
        JsonObject s = new JsonObject();
        s.addProperty("import_complete", imported);
        s.addProperty("history_count", historyCount);
        s.addProperty("source_history_outside_window", Math.max(0, historyCount - maxRecords));
        s.addProperty("evictions", evictionCount);
        s.addProperty("scan_errors", scanErrors);
        s.addProperty("tool_capture_drops", captureDrops);
        s.addProperty("unavailable", unavailableCount);
        s.addProperty("last_scan", lastScan);
        s.addProperty("max_records", maxRecords);
        s.addProperty("max_bytes", maxBytes);
        s.addProperty("unavailable_record_count", latest.values().stream().filter(r -> r.request.raw == null || r.response.raw == null).count());
        return s;
    }
    static JsonObject error(String code) { JsonObject x = new JsonObject(); x.addProperty("error", code); return x; }
    synchronized JsonObject dispatch(String route, JsonObject a) {
        if (route.equals("/status")) {
            JsonObject s = new JsonObject(); s.addProperty("bridge_version", 2); s.addProperty("extension_version", VERSION);
            s.addProperty("active_tools",true);s.addProperty("tool_capture_drops",captureDrops);
            s.addProperty("reused_message_hashes",reusedMessageHashes);
            s.addProperty("skipped_unchanged_reads",skippedUnchangedReads);
            JsonArray tools=new JsonArray(); for(ToolType t:capturedTools) tools.add(t.name().toLowerCase(Locale.ROOT)); s.add("captured_tools",tools);
            s.addProperty("eviction_policy","passive captures oldest-first; explicit MCP evidence last");
            s.addProperty("burp_version", api == null ? "synthetic" : safe(() -> api.burpSuite().version().toString()));
            s.addProperty("session", session); s.addProperty("record_count", latest.size()); s.addProperty("history_count", historyCount);
            s.addProperty("import_complete", imported); s.addProperty("capture", "proxy_history_poll_2_seconds_and_live_tool_callbacks"); s.addProperty("last_scan", lastScan);
            s.addProperty("retained_bytes_estimate", bytes); s.addProperty("max_bytes", maxBytes); s.addProperty("max_records", maxRecords);
            s.addProperty("evictions", evictionCount); s.addProperty("unavailable", unavailableCount); s.addProperty("scan_errors", scanErrors);
            s.addProperty("timestamp_source", "per_record: burp_proxy_received, extension_observed_request, or unavailable");
            s.addProperty("in_scope_count", latest.values().stream().filter(r -> r.meta.has("in_scope") && !r.meta.get("in_scope").isJsonNull() && r.meta.get("in_scope").getAsBoolean()).count());
            s.addProperty("unknown_scope_count", latest.values().stream().filter(r -> !r.meta.has("in_scope") || r.meta.get("in_scope").isJsonNull()).count());
            s.addProperty("out_of_scope_count", latest.values().stream().filter(r -> r.meta.has("in_scope") && !r.meta.get("in_scope").isJsonNull() && !r.meta.get("in_scope").getAsBoolean()).count());
            s.addProperty("source_history_outside_window", Math.max(0, historyCount - maxRecords));
            s.addProperty("unavailable_record_count", latest.values().stream().filter(r -> r.request.raw == null || r.response.raw == null).count());
            return s;
        }
        if (route.equals("/snapshot")) {
            snapshots.entrySet().removeIf(e -> e.getValue().expires < System.currentTimeMillis());
            String cursor = a.has("cursor") ? a.get("cursor").getAsString() : UUID.randomUUID().toString();
            int offset = a.has("offset") ? a.get("offset").getAsInt() : 0;
            if (!a.has("cursor")) {
                if (snapshots.size() >= 8) snapshots.remove(snapshots.keySet().iterator().next());
                snapshots.put(cursor, new Snapshot(latest.values().stream().map(r -> r.id + "@" + r.revision).toList(), System.currentTimeMillis() + 120000, coverage()));
            }
            Snapshot snap = snapshots.get(cursor);
            if (snap == null) return error("CURSOR_EXPIRED");
            if (offset < 0 || offset > snap.keys.size()) return error("INVALID_ARGUMENT");
            JsonArray items = new JsonArray(); int i = offset; int size = 0;
            for (; i < snap.keys.size() && items.size() < SNAPSHOT_PAGE; i++) {
                Record r = revisions.get(snap.keys.get(i)); if (r == null) return error("CURSOR_EXPIRED");
                int itemSize = JSON.toJson(r.meta).length();
                if (items.size() > 0 && size + itemSize > 1048576) break;
                items.add(r.meta); size += itemSize;
            }
            JsonObject out = new JsonObject(); out.add("items", items); out.add("coverage", snap.coverage); out.addProperty("cursor", cursor); out.addProperty("next_offset", i < snap.keys.size() ? i : null); return out;
        }
        if (!route.equals("/record") && !route.equals("/range")) return error("NOT_FOUND");
        String id = a.get("id").getAsString();
        Record r;
        if (a.has("revision") && !a.get("revision").isJsonNull()) {
            String key = id + "@" + a.get("revision").getAsInt(); r = revisions.get(key);
            if (r == null) return error("REVISION_UNAVAILABLE");
        } else r = latestById.get(id);
        if (r == null) return error(evicted.contains(id) ? "RECORD_EVICTED" : "REQUEST_NOT_FOUND");
        if (route.equals("/record")) return r.meta;
        String direction = a.get("direction").getAsString();
        if (!direction.equals("request") && !direction.equals("response")) return error("INVALID_ARGUMENT");
        byte[] raw = direction.equals("request") ? r.request.raw : r.response.raw;
        if (raw == null) return error("RAW_BYTES_UNAVAILABLE");
        int offset = a.get("offset").getAsInt(), length = a.get("length").getAsInt();
        if (offset < 0 || offset > raw.length || length < 1 || length > 524288) return error("INVALID_ARGUMENT");
        byte[] chunk = Arrays.copyOfRange(raw, offset, (int)Math.min(raw.length, (long)offset + length));
        JsonObject out = new JsonObject(); out.addProperty("base64", Base64.getEncoder().encodeToString(chunk)); out.addProperty("revision", r.revision); out.addProperty("total_length", raw.length); return out;
    }
    void startBridge() throws Exception {
        if(actions==null)actions=new BurpActions(this,api);
        byte[] secret = new byte[32]; new SecureRandom().nextBytes(secret); token = HexFormat.of().formatHex(secret);
        // java.base only: Burp's bundled runtime has no jdk.httpserver module (com.sun.net.httpserver).
        server = new BridgeServer((int) setting("burp.traffic.port", 0, 0, 65535), 2, this::handle);
        JsonObject cfg = new JsonObject(); cfg.addProperty("url", "http://127.0.0.1:" + server.port()); cfg.addProperty("token", token);
        Files.createDirectories(config.toAbsolutePath().getParent());
        Path tmp = Files.createTempFile(config.toAbsolutePath().getParent(), ".bridge-", ".tmp");
        try {
            var acl = Files.getFileAttributeView(tmp, AclFileAttributeView.class);
            if (acl != null) {
                var owner = Files.getOwner(tmp);
                acl.setAcl(List.of(AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(owner).setPermissions(EnumSet.allOf(AclEntryPermission.class)).build()));
            } else Files.setPosixFilePermissions(tmp, PosixFilePermissions.fromString("rw-------"));
            Files.writeString(tmp, JSON.toJson(cfg));
            Files.move(tmp, config, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } finally { Files.deleteIfExists(tmp); }
    }
    BridgeServer.Response handle(BridgeServer.Request request) {
        int status = 200; JsonObject result;
        try {
            String auth = request.header("Authorization"), host = request.header("Host");
            if (auth == null || !MessageDigest.isEqual(auth.getBytes(StandardCharsets.UTF_8), ("Bearer " + token).getBytes(StandardCharsets.UTF_8))) { status = 401; result = error("AUTH_FAILED"); }
            else if (request.header("Origin") != null || !("127.0.0.1:" + server.port()).equals(host)) { status = 403; result = error("INVALID_ORIGIN"); }
            else if (!request.method().equals("POST") || request.query() != null) { status = 405; result = error("INVALID_ARGUMENT"); }
            else {
                boolean action = request.path().equals("/actions");
                byte[] input = request.body();   // null when larger than BridgeServer.MAX_BODY_BYTES
                if (input == null || input.length > (action ? BridgeServer.MAX_BODY_BYTES : 8192)) { status = 413; result = error("PAYLOAD_TOO_LARGE"); }
                else {
                    JsonObject args = JsonParser.parseString(new String(input, StandardCharsets.UTF_8)).getAsJsonObject();
                    result = action ? actions.dispatch(args) : dispatch(request.path(), args);
                }
            }
        } catch (Exception e) { status = 400; result = error("INVALID_ARGUMENT"); }
        return new BridgeServer.Response(status, JSON.toJson(result).getBytes(StandardCharsets.UTF_8));
    }
    synchronized void close() {
        closed = true;
        if (scanner != null) scanner.shutdownNow();
        if (server != null) server.close();
        if(captureWorker!=null)captureWorker.shutdownNow();
        if(actions!=null)actions.close();
        revisions.clear(); passiveOrder.clear(); pinnedOrder.clear(); latest.clear(); latestById.clear();
        seenProxy.clear(); evicted.clear(); snapshots.clear();
        try { if (config != null && Files.exists(config) && Files.readString(config).contains(token == null ? "unmatchable" : token)) Files.delete(config); } catch (IOException ignored) {}
    }
}
