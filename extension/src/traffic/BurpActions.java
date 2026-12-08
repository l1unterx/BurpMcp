package traffic;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.*;
import burp.api.montoya.http.*;
import burp.api.montoya.http.message.*;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.*;
import burp.api.montoya.scanner.audit.Audit;
import burp.api.montoya.collaborator.*;
import burp.api.montoya.burpsuite.TaskExecutionEngine.TaskExecutionEngineState;
import burp.api.montoya.sitemap.SiteMapFilter;
import com.google.gson.*;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;

/** Supported Montoya operations only. No reflection, GUI scraping, or automatic retries. */
class BurpActions implements AutoCloseable {
    final TrafficExtension owner;
    final MontoyaApi api;
    final LinkedHashMap<String, Job> jobs = new LinkedHashMap<>();
    // Jobs whose result payload is still held, oldest first. Older finished jobs keep their ID, arguments
    // fingerprint and final state (so a repeat never re-executes) but drop the result payload.
    final ArrayDeque<Job> liveJobs = new ArrayDeque<>();
    int liveJobLimit = 1024, jobLimit = 16384;   // non-final so the harness can exercise compaction
    // Collaborator HTTP interaction -> evidence reference, so repeated polls do not re-import duplicates.
    final LinkedHashMap<String, JsonObject> collaboratorEvidence = new LinkedHashMap<>();
    final Map<String, ScanTask> scans = new ConcurrentHashMap<>();
    final ExecutorService executor = new ThreadPoolExecutor(1, 1, 0, TimeUnit.SECONDS,
        new ArrayBlockingQueue<>(16), r -> { Thread t=new Thread(r,"burp-mcp-actions"); t.setDaemon(true); return t; }, new ThreadPoolExecutor.AbortPolicy());
    volatile CollaboratorClient collaborator;
    volatile boolean closed;
    long lastSend;
    static final Set<String> TOOLS = Set.of("burp_capabilities","burp_send_request","burp_send_to_tool","burp_task","burp_scope","burp_proxy_intercept","burp_scan","burp_scan_task","burp_issues","burp_config","burp_task_engine","burp_collaborator","burp_site_map","burp_organizer","burp_cookie_jar","burp_websocket_history","burp_race");
    final Map<String, RaceEngine> races = new ConcurrentHashMap<>();   // running race experiments, by operation_id (for off-executor cancel)

    BurpActions(TrafficExtension owner, MontoyaApi api) { this.owner=owner; this.api=api; }
    static class Failure extends RuntimeException { final String code; Failure(String code) { super(code); this.code=code; } }
    static JsonObject obj() { return new JsonObject(); }
    static String str(JsonObject a,String key,String fallback) { return !a.has(key)||a.get(key).isJsonNull()?fallback:a.get(key).getAsString(); }
    static int num(JsonObject a,String key,int fallback) { return !a.has(key)?fallback:a.get(key).getAsBigDecimal().intValueExact(); }
    static boolean bool(JsonObject a,String key,boolean fallback) { return !a.has(key)?fallback:a.get(key).getAsBoolean(); }
    static JsonObject ok(String state) { JsonObject r=obj(); r.addProperty("state",state); return r; }
    boolean professional() { return api!=null && api.burpSuite().version().edition()==BurpSuiteEdition.PROFESSIONAL; }
    void requirePro() { if (!professional()) throw new Failure("PROFESSIONAL_REQUIRED"); }
    static String code(Exception e) {
        if (e instanceof Failure f) return f.code;
        // Malformed numbers/dates in arguments are caller errors, not Burp failures.
        if (e instanceof IllegalArgumentException || e instanceof java.time.DateTimeException || e instanceof ArithmeticException) return "INVALID_ARGUMENT";
        return "BURP_OPERATION_FAILED";
    }

    static final class Job {
        final String id, fingerprint, tool;
        volatile String state="queued";
        volatile JsonObject result;
        volatile boolean resultExpired;
        Job(String id,String fingerprint,String tool) { this.id=id; this.fingerprint=fingerprint; this.tool=tool; }
        boolean finished() { return state.equals("completed") || state.equals("failed"); }
        JsonObject view() {
            JsonObject r=obj(); r.addProperty("operation_id",id); r.addProperty("tool",tool); r.addProperty("state",state);
            if(resultExpired) r.addProperty("result_expired",true); else if(result!=null) r.add("result",result);
            return r;
        }
    }
    JsonObject dispatch(JsonObject envelope) {
        try {
            String tool=envelope.get("tool").getAsString();
            JsonObject a=envelope.getAsJsonObject("args");
            if (!TOOLS.contains(tool) || a==null) return TrafficExtension.error("INVALID_ARGUMENT");
            if (tool.equals("burp_capabilities")) return capabilities();
            if (tool.equals("burp_task")) {
                synchronized(jobs) { Job j=jobs.get(str(a,"operation_id","")); return j==null?TrafficExtension.error("OPERATION_NOT_FOUND"):j.view(); }
            }
            // Cancel runs OFF the single-thread job executor (which a running race occupies), so
            // it can actually set the running experiment's cooperative cancel flag.
            if (tool.equals("burp_race") && a.has("cancel_operation_id")) {
                RaceEngine e=races.get(str(a,"cancel_operation_id","")); if(e==null) return TrafficExtension.error("OPERATION_NOT_FOUND");
                e.cancel(); JsonObject r=ok("cancel_requested"); r.addProperty("operation_id",str(a,"cancel_operation_id","")); return r;
            }
            if (api==null) return TrafficExtension.error("CAPABILITY_UNAVAILABLE");
            if (mutation(tool,a)) return enqueue(tool,a);
            return read(tool,a);
        } catch(Exception e) { return TrafficExtension.error(code(e)); }
    }
    static boolean mutation(String tool,JsonObject a) {
        return switch(tool) {
            case "burp_send_request","burp_send_to_tool","burp_scan" -> true;
            case "burp_race" -> !a.has("cancel_operation_id");
            case "burp_scope" -> !str(a,"action","check").equals("check");
            case "burp_proxy_intercept" -> a.has("enabled");
            case "burp_scan_task" -> str(a,"action","status").equals("delete");
            case "burp_config","burp_cookie_jar" -> str(a,"action","get").equals("set");
            case "burp_task_engine" -> a.has("state");
            case "burp_collaborator" -> str(a,"action","").equals("generate");
            default -> false;
        };
    }
    JsonObject enqueue(String tool,JsonObject a) {
        String id=str(a,"operation_id","");
        if (!id.matches("[A-Za-z0-9_.:-]{8,80}")) throw new Failure("INVALID_OPERATION_ID");
        // The output budget shapes only the reply, so changing it is not an argument conflict.
        JsonObject identity=a.deepCopy(); identity.remove("max_output_bytes");
        String fingerprint=TrafficExtension.sha((tool+TrafficExtension.JSON.toJson(identity)).getBytes(StandardCharsets.UTF_8));
        synchronized(jobs) {
            Job old=jobs.get(id);
            if(old!=null) { if(!old.fingerprint.equals(fingerprint)) throw new Failure("OPERATION_ID_CONFLICT"); return old.view(); }
            if(closed) throw new Failure("EXTENSION_UNLOADED");
            if(!makeRoom()) throw new Failure("OPERATION_LIMIT");
            Job j=new Job(id,fingerprint,tool);
            try {
                executor.execute(() -> {
                    j.state="running";
                    try { j.result=execute(tool,a); j.state="completed"; }
                    catch(Exception e) { j.result=TrafficExtension.error(code(e)); j.state="failed"; }
                });
            } catch(RejectedExecutionException e) {
                // Nothing ran, so the ID is not recorded: the caller can resubmit the same operation later.
                throw new Failure("BUSY");
            }
            jobs.put(id,j); liveJobs.addLast(j);
            return j.view();
        }
    }
    /** Make room for one job: drop the result payload of the oldest finished job if needed. Caller holds jobs. */
    boolean makeRoom() {
        if(jobs.size()>=jobLimit) return false;
        if(liveJobs.size()<liveJobLimit) return true;
        for(Iterator<Job> it=liveJobs.iterator(); it.hasNext();) {
            Job j=it.next();
            if(j.finished()) { j.resultExpired=true; j.result=null; it.remove(); return true; }
        }
        return false;
    }
    JsonObject capabilities() {
        JsonObject out=obj(); out.addProperty("edition",api==null?"synthetic":api.burpSuite().version().edition().name());
        out.addProperty("active_tools",true); out.addProperty("network_scope","Burp target scope; manual sends never follow redirects");
        out.addProperty("job_limit",1024); out.addProperty("concurrent_manual_sends",1);
        out.add("tools",TrafficExtension.JSON.toJsonTree(new TreeSet<>(TOOLS)));
        out.addProperty("scanner_available",professional()); out.addProperty("collaborator_available",professional());
        out.add("limitations",TrafficExtension.JSON.toJsonTree(List.of("Repeater API creates tabs; it cannot click Send or enumerate/edit existing tabs. Use burp_send_request for execution.","Intruder API creates tabs; it cannot start arbitrary existing attacks or read their full results.","No universal GUI automation, Sequencer session control, extension installation, arbitrary scripts, or WebSocket replay.","Only scans created by this MCP session have controllable task IDs. Configuration APIs expose supported settings, not every UI action.","Professional features require Burp Professional; live API behavior must be verified in the installed edition.")));
        return out;
    }
    byte[] raw(JsonObject input) {
        String value=str(input,"raw_base64",null);
        byte[] data=value==null?str(input,"raw_text","").getBytes(StandardCharsets.UTF_8):Base64.getDecoder().decode(value);
        if(data.length>262144) throw new Failure("REQUEST_TOO_LARGE");
        return data;
    }
    HttpRequest request(JsonObject input) {
        if(input.has("request_id")) {
            TrafficExtension.Record r=owner.findRecord(input.get("request_id").getAsString(),num(input,"revision",-1));
            if(r.request.raw==null) throw new Failure("RAW_BYTES_UNAVAILABLE");
            if(!r.meta.has("service") || !r.meta.get("service").isJsonObject()) throw new Failure("SERVICE_UNAVAILABLE");
            JsonObject s=r.meta.getAsJsonObject("service");
            return HttpRequest.httpRequest(HttpService.httpService(s.get("host").getAsString(),s.get("port").getAsInt(),s.get("scheme").getAsString().equals("https")),ByteArray.byteArray(r.request.raw));
        }
        String host=str(input,"host",""); int port=num(input,"port",443);
        if(host.isBlank() || host.matches(".*[\\s/@?#].*") || port<1 || port>65535) throw new Failure("INVALID_ARGUMENT");
        HttpService service=HttpService.httpService(host,port,bool(input,"tls",true));
        if(input.has("http2_headers")) {
            List<HttpHeader> headers=new ArrayList<>();
            long headerBytes=0;
            for(JsonElement item:input.getAsJsonArray("http2_headers")) {
                JsonArray pair=item.getAsJsonArray(); if(pair.size()!=2) throw new Failure("INVALID_ARGUMENT");
                headerBytes+=pair.get(0).getAsString().getBytes(StandardCharsets.UTF_8).length+pair.get(1).getAsString().getBytes(StandardCharsets.UTF_8).length+4L;
                if(headerBytes>262144)throw new Failure("REQUEST_TOO_LARGE");
                headers.add(HttpHeader.httpHeader(pair.get(0).getAsString(),pair.get(1).getAsString()));
            }
            byte[] body=Base64.getDecoder().decode(str(input,"body_base64",""));
            if(headerBytes+body.length>262144) throw new Failure("REQUEST_TOO_LARGE");
            return HttpRequest.http2Request(service,headers,ByteArray.byteArray(body));
        }
        return HttpRequest.httpRequest(service,ByteArray.byteArray(raw(input)));
    }
    void scope(HttpRequest request) {
        String host=request.httpService().host();
        if(host.contains(":")) host="["+host+"]";
        String path=request.path(); if(path==null||!path.startsWith("/")) path="/";
        String url=(request.httpService().secure()?"https":"http")+"://"+host+":"+request.httpService().port()+path;
        if(!api.scope().isInScope(url)) throw new Failure("OUT_OF_SCOPE");
    }
    void scopeUrl(String value) {
        URI url=URI.create(value);
        if(!Set.of("http","https").contains(url.getScheme()) || url.getHost()==null || url.getUserInfo()!=null) throw new Failure("INVALID_URL");
        if(!api.scope().isInScope(value)) throw new Failure("OUT_OF_SCOPE");
    }
    HttpRequestResponse send(HttpRequest request,JsonObject a) {
        int timeout=num(a,"timeout_ms",15000);
        if(timeout<1000||timeout>60000) throw new Failure("INVALID_ARGUMENT");
        HttpMode mode=HttpMode.valueOf(str(a,"http_mode","AUTO"));
        if(mode==HttpMode.HTTP_2_IGNORE_ALPN) throw new Failure("INVALID_ARGUMENT");
        return api.http().sendRequest(request, RequestOptions.requestOptions().withHttpMode(mode).withRedirectionMode(RedirectionMode.NEVER).withResponseTimeout(timeout));
    }
    // ---- burp_race: client-side barrier-synchronized concurrent replay (NOT single-packet) ----
    byte[] applyMutation(byte[] base, String find, String replace) {
        if(find==null||find.isEmpty()) return base.clone();
        // ISO-8859-1 is a lossless byte<->char mapping, so textual find/replace preserves binary bytes.
        String s=new String(base, StandardCharsets.ISO_8859_1).replace(find, replace==null?"":replace);
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }
    JsonObject phase(String label, JsonElement items, HttpMode mode, int timeout) {
        JsonArray out=new JsonArray();
        if(items!=null && items.isJsonArray()) for(JsonElement it:items.getAsJsonArray()) {
            JsonObject step=obj();
            try {
                HttpRequest req=request(it.getAsJsonObject()); scope(req);
                HttpRequestResponse rr=api.http().sendRequest(req, RequestOptions.requestOptions().withHttpMode(mode).withRedirectionMode(RedirectionMode.NEVER).withResponseTimeout(timeout));
                JsonObject stored=owner.retainExchange(rr.request(), rr.response(),"mcp_race_"+label,Instant.now(),rr.response()==null?null:Instant.now(),null);
                step.addProperty("request_id",str(stored,"request_id",null));
                step.addProperty("status", rr.response()==null?0:(int)rr.response().statusCode());
            } catch(Exception e) { step.addProperty("error", code(e)); }
            out.add(step);
        }
        JsonObject r=obj(); r.add(label, out); return r;
    }
    JsonObject race(JsonObject a) throws Exception {
        String id=str(a,"operation_id","");
        HttpRequest base=request(a.getAsJsonObject("request")); scope(base);
        final HttpService service=base.httpService();
        final int timeout=num(a,"timeout_ms",15000); if(timeout<1000||timeout>60000) throw new Failure("INVALID_ARGUMENT");
        final HttpMode mode=HttpMode.valueOf(str(a,"http_mode","AUTO")); if(mode==HttpMode.HTTP_2_IGNORE_ALPN) throw new Failure("INVALID_ARGUMENT");
        byte[] baseBytes=base.toByteArray().getBytes();

        RaceEngine.Config c=new RaceEngine.Config();
        c.concurrency=num(a,"concurrency",1); c.iterations=num(a,"iterations",1); c.requestsPerRound=num(a,"requests_per_round",1);
        c.mode=str(a,"execution_mode","barrier"); c.perRequestTimeoutMs=timeout; c.overallDeadlineMs=num(a,"overall_timeout_ms",60000);
        // (connection_mode removed: it set a flag the engine never acted on; Montoya governs real
        //  connection reuse, so advertising a reuse/independent control was misleading.)
        c.variants=new ArrayList<>();
        if(a.has("mutations") && a.get("mutations").isJsonArray() && a.getAsJsonArray("mutations").size()>0)
            for(JsonElement m:a.getAsJsonArray("mutations")) { JsonObject mo=m.getAsJsonObject(); c.variants.add(applyMutation(baseBytes, str(mo,"find",""), str(mo,"replace",""))); }
        else c.variants.add(baseBytes);
        c.markers=new ArrayList<>();
        if(a.has("invariants") && a.get("invariants").isJsonArray())
            for(JsonElement iv:a.getAsJsonArray("invariants")) { JsonObject io=iv.getAsJsonObject(); if(io.has("marker")) c.markers.add(str(io,"marker","")); }
        RaceEngine.validate(c);   // server-side ceilings; throws INVALID on violation

        JsonObject out=obj();
        out.addProperty("schema_version",1); out.addProperty("experiment_id",id);
        out.addProperty("synchronization","client-side barrier dispatch; NOT a single-packet/last-byte-sync attack — use Turbo Intruder for the tightest TOCTOU windows");
        if(a.has("prep")) out.add("preparation", phase("prep", a.get("prep"), mode, timeout).get("prep"));

        RaceEngine engine=new RaceEngine(); races.put(id, engine);
        List<RaceEngine.Result> results;
        RequestOptions opts=RequestOptions.requestOptions().withHttpMode(mode).withRedirectionMode(RedirectionMode.NEVER).withResponseTimeout(timeout);
        try {
            RaceEngine.Sender sender=(worker,bytes)->{
                try {
                    HttpRequest req=HttpRequest.httpRequest(service, ByteArray.byteArray(bytes)); scope(req);
                    HttpRequestResponse rr=api.http().sendRequest(req, opts);
                    if(rr==null) return RaceEngine.Sent.failure("NO_RESPONSE_OBJECT");
                    byte[] body=rr.response()==null?new byte[0]:rr.response().body().getBytes();
                    return new RaceEngine.Sent(rr.response()==null?0:(int)rr.response().statusCode(), body, rr);
                } catch(Exception e) { return RaceEngine.Sent.failure(code(e)); }
            };
            results=engine.run(c, sender);
        } finally { races.remove(id); }

        // store evidence + build compact per-request view
        JsonArray perReq=new JsonArray(); JsonArray trafficIds=new JsonArray();
        Map<Integer,List<RaceEngine.Result>> byRound=new TreeMap<>();
        Map<String,Integer> statusDist=new TreeMap<>(); Map<String,Integer> bodyHashes=new LinkedHashMap<>();
        int success=0, failed=0; double dmin=Double.MAX_VALUE,dmax=0,dsum=0; int dcount=0;
        for(RaceEngine.Result r:results) {
            byRound.computeIfAbsent(r.round,k->new ArrayList<>()).add(r);
            JsonObject pr=obj(); pr.addProperty("worker",r.worker); pr.addProperty("round",r.round); pr.addProperty("sequence",r.sequence); pr.addProperty("variant",r.variant);
            if(r.error) { failed++; pr.addProperty("error",r.errorKind); }
            else {
                success++; pr.addProperty("status",r.status); pr.addProperty("duration_ms",Math.round(r.durationMs*100)/100.0); pr.addProperty("body_hash",r.bodyHash);
                statusDist.merge(String.valueOf(r.status),1,Integer::sum); bodyHashes.merge(r.bodyHash,1,Integer::sum);
                dmin=Math.min(dmin,r.durationMs); dmax=Math.max(dmax,r.durationMs); dsum+=r.durationMs; dcount++;
                if(r.handle instanceof HttpRequestResponse hr) {
                    JsonObject stored=owner.retainExchange(hr.request(), hr.response(),"mcp_race",Instant.now(),hr.response()==null?null:Instant.now(),null);
                    String tid=str(stored,"request_id",null); if(tid!=null){ pr.addProperty("request_id",tid); trafficIds.add(tid); }
                }
            }
            if(perReq.size()<256) perReq.add(pr);
        }
        out.addProperty("total_requests",results.size()); out.addProperty("successful",success); out.addProperty("failed",failed);
        out.add("status_distribution",TrafficExtension.JSON.toJsonTree(statusDist));
        JsonObject timing=obj(); timing.addProperty("response_ms_min",dcount==0?null:Math.round(dmin*100)/100.0);
        timing.addProperty("response_ms_max",Math.round(dmax*100)/100.0); timing.addProperty("response_ms_mean",dcount==0?null:Math.round(dsum/dcount*100)/100.0);
        JsonArray skews=new JsonArray(); for(var en:byRound.entrySet()){ JsonObject s=obj(); s.addProperty("round",en.getKey()); s.addProperty("dispatch_skew_ms",Math.round(RaceEngine.dispatchSkewMs(en.getValue())*1000)/1000.0); skews.add(s); }
        timing.add("dispatch_skew_ms_per_round",skews); out.add("timing",timing);
        JsonObject dups=obj(); for(var en:bodyHashes.entrySet()) if(en.getValue()>1) dups.addProperty(en.getKey(),en.getValue());
        out.add("duplicate_response_bodies",dups);

        // invariants — report observed vs threshold + evidence; SUSPECTED, never an auto-confirmed finding
        if(a.has("invariants") && a.get("invariants").isJsonArray()) {
            JsonArray inv=new JsonArray();
            for(JsonElement iv:a.getAsJsonArray("invariants")) {
                JsonObject io=iv.getAsJsonObject(); JsonObject res=obj(); String type=str(io,"type","");
                res.addProperty("type",type); res.addProperty("verdict","suspected (verify application state; not an auto-confirmed finding)");
                if(type.equals("marker_count_max")) {
                    String marker=str(io,"marker",""); int max=num(io,"max",1), count=0;
                    for(RaceEngine.Result r:results) if(!r.error && r.markerHits.contains(marker)) count++;
                    res.addProperty("marker",marker); res.addProperty("observed",count); res.addProperty("max",max); res.addProperty("violated",count>max);
                } else if(type.equals("status_count_max")) {
                    int st=num(io,"status",200), max=num(io,"max",1), count=0;
                    for(RaceEngine.Result r:results) if(!r.error && r.status==st) count++;
                    res.addProperty("status",st); res.addProperty("observed",count); res.addProperty("max",max); res.addProperty("violated",count>max);
                } else if(type.equals("distinct_body_count")) {
                    res.addProperty("observed_distinct",bodyHashes.size());
                } else res.addProperty("error","unknown invariant type");
                inv.add(res);
            }
            out.add("invariant_results",inv);
        }
        if(a.has("verify")) out.add("verification", phase("verify", a.get("verify"), mode, timeout).get("verify"));
        out.add("request_ids",trafficIds); out.add("per_request",perReq);
        out.addProperty("network_sent",true); out.addProperty("automatic_redirects",false);
        return out;
    }
    JsonObject execute(String tool,JsonObject a) throws Exception {
        if(closed) throw new Failure("EXTENSION_UNLOADED");
        switch(tool) {
            case "burp_race": return race(a);
            case "burp_send_request": {
                HttpRequest req=request(a.getAsJsonObject("request")); scope(req);
                long delay=250-(System.currentTimeMillis()-lastSend); if(delay>0) Thread.sleep(delay);
                scope(req); lastSend=System.currentTimeMillis();
                Instant observed=Instant.now();
                HttpRequestResponse result=send(req,a);
                if(result==null) throw new Failure("NO_RESPONSE_OBJECT");
                JsonObject stored=owner.retainExchange(result.request(), result.response(), "mcp_send",observed,result.response()==null?null:Instant.now(),null);
                stored.addProperty("network_sent",true); stored.addProperty("automatic_redirects",false); return stored;
            }
            case "burp_send_to_tool": return handoff(a);
            case "burp_scope": {
                String url=str(a,"url",""); URI u=URI.create(url);
                if(!Set.of("http","https").contains(u.getScheme())||u.getHost()==null) throw new Failure("INVALID_URL");
                switch(str(a,"action","")) { case "include" -> api.scope().includeInScope(url); case "exclude" -> api.scope().excludeFromScope(url); default -> throw new Failure("INVALID_ARGUMENT"); }
                return ok("scope_updated");
            }
            case "burp_proxy_intercept": {
                if(bool(a,"enabled",false))api.proxy().enableIntercept();else api.proxy().disableIntercept();
                return ok("interception_updated");
            }
            case "burp_task_engine": {
                api.burpSuite().taskExecutionEngine().setState(TaskExecutionEngineState.valueOf(str(a,"state",""))); return ok("task_engine_updated");
            }
            case "burp_config": {
                String json=str(a,"options_json",""); JsonParser.parseString(json).getAsJsonObject();
                if(str(a,"level","project").equals("project"))api.burpSuite().importProjectOptionsFromJson(json);else api.burpSuite().importUserOptionsFromJson(json);
                return ok("settings_applied");
            }
            case "burp_scan": {
                requirePro(); if(scans.size()>=128)throw new Failure("SCAN_LIMIT");
                String kind=str(a,"kind",""); ScanTask task;
                if(kind.equals("crawl")) {
                    List<String> urls=new ArrayList<>(); for(JsonElement u:a.getAsJsonArray("urls")) { scopeUrl(u.getAsString()); urls.add(u.getAsString()); }
                    if(urls.isEmpty()||urls.size()>20)throw new Failure("INVALID_ARGUMENT");
                    task=api.scanner().startCrawl(CrawlConfiguration.crawlConfiguration(urls.toArray(String[]::new)));
                } else {
                    HttpRequest req=request(a.getAsJsonObject("request"));scope(req);
                    BuiltInAuditConfiguration config=switch(kind) { case "active_audit" -> BuiltInAuditConfiguration.LEGACY_ACTIVE_AUDIT_CHECKS; case "passive_audit" -> BuiltInAuditConfiguration.LEGACY_PASSIVE_AUDIT_CHECKS; default -> throw new Failure("INVALID_ARGUMENT"); };
                    HttpRequestResponse passive=null;
                    if(kind.equals("passive_audit")) {
                        JsonObject input=a.getAsJsonObject("request");
                        if(!input.has("request_id"))throw new Failure("PASSIVE_AUDIT_REQUIRES_RESPONSE");
                        var r=owner.findRecord(input.get("request_id").getAsString(),num(input,"revision",-1));
                        if(r.response.raw==null)throw new Failure("RAW_BYTES_UNAVAILABLE");
                        passive=HttpRequestResponse.httpRequestResponse(req,HttpResponse.httpResponse(ByteArray.byteArray(r.response.raw)));
                    }
                    Audit audit=api.scanner().startAudit(AuditConfiguration.auditConfiguration(config));
                    try {
                        if(passive!=null) audit.addRequestResponse(passive); else audit.addRequest(req);
                    } catch(Exception e) { audit.delete(); throw e; }
                    task=audit;
                }
                String id=UUID.randomUUID().toString(); scans.put(id,task); JsonObject out=ok("scan_started"); out.addProperty("task_id",id); out.addProperty("kind",kind); return out;
            }
            case "burp_scan_task": {
                ScanTask task=scans.remove(str(a,"task_id","")); if(task==null)throw new Failure("SCAN_NOT_FOUND");task.delete();return ok("scan_deleted");
            }
            case "burp_collaborator": {
                requirePro(); CollaboratorClient c=collaborator();
                CollaboratorPayload p=a.has("custom_data")?c.generatePayload(a.get("custom_data").getAsString()):c.generatePayload();
                JsonObject out=obj();out.addProperty("payload",p.toString());out.addProperty("payload_id",p.id().toString());return out;
            }
            case "burp_cookie_jar": {
                ZonedDateTime expiry=a.has("expiration")?ZonedDateTime.parse(a.get("expiration").getAsString()):null;
                api.http().cookieJar().setCookie(str(a,"name",""),str(a,"value",""),str(a,"domain",""),str(a,"path","/"),expiry);return ok("cookie_set");
            }
            default: throw new Failure("CAPABILITY_UNAVAILABLE");
        }
    }
    JsonObject handoff(JsonObject a) {
        JsonObject input=a.getAsJsonObject("request"); HttpRequest req=request(input);
        String tool=str(a,"tool",""),tab=str(a,"tab_name",null),direction=str(a,"direction","request");
        switch(tool) {
            case "repeater" -> api.repeater().sendToRepeater(req,tab);
            case "intruder" -> api.intruder().sendToIntruder(req,tab);
            case "organizer","site_map" -> {
                HttpResponse response=null;
                if(input.has("request_id")) {var r=owner.findRecord(input.get("request_id").getAsString(),num(input,"revision",-1));if(r.response.raw!=null)response=HttpResponse.httpResponse(ByteArray.byteArray(r.response.raw));}
                if(tool.equals("organizer") && response==null)api.organizer().sendToOrganizer(req);
                else if(tool.equals("organizer"))api.organizer().sendToOrganizer(HttpRequestResponse.httpRequestResponse(req,response));
                else api.siteMap().add(HttpRequestResponse.httpRequestResponse(req,response));
            }
            case "comparer","decoder" -> {
                ByteArray data=req.toByteArray();
                if(direction.equals("response")) {var r=owner.findRecord(str(input,"request_id",""),num(input,"revision",-1));if(r.response.raw==null)throw new Failure("RAW_BYTES_UNAVAILABLE");data=ByteArray.byteArray(r.response.raw);}
                if(tool.equals("comparer"))api.comparer().sendToComparer(data);else api.decoder().sendToDecoder(data);
            }
            default -> throw new Failure("CAPABILITY_UNAVAILABLE");
        }
        JsonObject out=ok("handed_off");out.addProperty("tool",tool);out.addProperty("network_sent",false);return out;
    }
    synchronized CollaboratorClient collaborator() { if(collaborator==null)collaborator=api.collaborator().createClient();return collaborator; }
    interface Row { JsonObject get(int i); }
    JsonObject page(JsonObject a,int total,Row row) {
        int offset=num(a,"offset",0),limit=num(a,"limit",20),budget=num(a,"max_output_bytes",16384);
        if(offset<0||offset>total||limit<1||limit>100||budget<1024||budget>1048576)throw new Failure("INVALID_ARGUMENT");
        JsonObject out=obj();JsonArray items=new JsonArray();out.add("items",items);out.addProperty("total",total);out.addProperty("collection_consistency","live_offset_not_snapshot");
        int i=offset;
        while(i<total&&items.size()<limit) {
            JsonObject r=row.get(i);r.addProperty("index",i);items.add(r);out.addProperty("next_offset",i+1<total?i+1:null);
            if(TrafficExtension.JSON.toJson(out).getBytes(StandardCharsets.UTF_8).length>budget-256) {items.remove(items.size()-1);if(items.isEmpty())throw new Failure("PAYLOAD_TOO_LARGE");break;}
            i++;
        }
        out.addProperty("next_offset",i<total?i:null);return out;
    }
    JsonObject exchangeSummary(HttpRequestResponse rr) {
        JsonObject r=obj();r.addProperty("url",TrafficExtension.safe(()->rr.request().url()));r.addProperty("method",TrafficExtension.safe(()->rr.request().method()));r.addProperty("status",rr.hasResponse()?(int)rr.response().statusCode():null);
        r.addProperty("request_size",TrafficExtension.safe(()->rr.request().toByteArray().length()));r.addProperty("response_size",rr.hasResponse()?TrafficExtension.safe(()->rr.response().toByteArray().length()):null);return r;
    }
    JsonObject read(String tool,JsonObject a) {
        switch(tool) {
            case "burp_scope": {JsonObject r=obj();r.addProperty("in_scope",api.scope().isInScope(str(a,"url","")));return r;}
            case "burp_proxy_intercept": {JsonObject r=obj();r.addProperty("enabled",api.proxy().isInterceptEnabled());return r;}
            case "burp_task_engine": {JsonObject r=obj();r.addProperty("state",api.burpSuite().taskExecutionEngine().getState().name());return r;}
            case "burp_config": {
                List<String> paths=new ArrayList<>();if(a.has("paths"))for(JsonElement p:a.getAsJsonArray("paths"))paths.add(p.getAsString());
                String value=str(a,"level","project").equals("project")?api.burpSuite().exportProjectOptionsAsJson(paths.toArray(String[]::new)):api.burpSuite().exportUserOptionsAsJson(paths.toArray(String[]::new));
                JsonObject r=obj();r.add("options",JsonParser.parseString(value));return r;
            }
            case "burp_scan_task": {
                ScanTask t=scans.get(str(a,"task_id",""));if(t==null)throw new Failure("SCAN_NOT_FOUND");
                JsonObject r=obj();r.addProperty("task_id",a.get("task_id").getAsString());r.addProperty("status",t.statusMessage());r.addProperty("request_count",t.requestCount());r.addProperty("error_count",t.errorCount());return r;
            }
            case "burp_site_map","burp_organizer": {
                // A URL prefix lets Burp filter the Site Map instead of materializing every item per page.
                String prefix=str(a,"url_prefix",null);
                List<? extends HttpRequestResponse> rows=tool.equals("burp_organizer")?api.organizer().items()
                    :prefix==null?api.siteMap().requestResponses():api.siteMap().requestResponses(SiteMapFilter.prefixFilter(prefix));
                if(a.has("import_index")) {int index=num(a,"import_index",-1);if(index<0||index>=rows.size())throw new Failure("INVALID_ARGUMENT");var rr=rows.get(index);return owner.retainExchange(rr.request(),rr.response(),tool.substring(5),null,null,null);}
                return page(a,rows.size(),i->exchangeSummary(rows.get(i)));
            }
            case "burp_issues": {
                requirePro();String prefix=str(a,"url_prefix",null);
                var issues=prefix==null?api.siteMap().issues():api.siteMap().issues(SiteMapFilter.prefixFilter(prefix));
                if(a.has("index")) {
                    int index=num(a,"index",-1);if(index<0||index>=issues.size())throw new Failure("INVALID_ARGUMENT");var issue=issues.get(index);
                    JsonObject r=obj();r.addProperty("name",issue.name());r.addProperty("severity",issue.severity().name());r.addProperty("confidence",issue.confidence().name());r.addProperty("base_url",issue.baseUrl());
                    if(bool(a,"include_details",false)){r.addProperty("detail",issue.detail());r.addProperty("remediation",issue.remediation());}
                    if(bool(a,"import_evidence",false)) {
                        // Check the size first: failing halfway would leave a partial, unreported import.
                        var evidence=issue.requestResponses(); if(evidence.size()>100)throw new Failure("PAYLOAD_TOO_LARGE");
                        JsonArray refs=new JsonArray();for(var rr:evidence)refs.add(owner.retainExchange(rr.request(),rr.response(),"scanner_issue",null,null,null));r.add("evidence",refs);
                    }
                    return r;
                }
                return page(a,issues.size(),i->{var issue=issues.get(i);JsonObject r=obj();r.addProperty("name",issue.name());r.addProperty("severity",issue.severity().name());r.addProperty("base_url",issue.baseUrl());return r;});
            }
            case "burp_cookie_jar": {
                var cookies=api.http().cookieJar().cookies();return page(a,cookies.size(),i->{var c=cookies.get(i);JsonObject r=obj();r.addProperty("name",c.name());r.addProperty("value",c.value());r.addProperty("domain",c.domain());r.addProperty("path",c.path());r.addProperty("expiration",c.expiration().map(ZonedDateTime::toString).orElse(null));return r;});
            }
            case "burp_collaborator": {
                requirePro();var c=collaborator();var interactions=a.has("payload_id")?c.getInteractions(InteractionFilter.interactionIdFilter(a.get("payload_id").getAsString())):c.getAllInteractions();
                return page(a,interactions.size(),i->{var interaction=interactions.get(i);JsonObject r=obj();r.addProperty("id",interaction.id().toString());r.addProperty("type",interaction.type().name());r.addProperty("timestamp",interaction.timeStamp().toString());r.addProperty("client_ip",interaction.clientIp().getHostAddress());r.addProperty("client_port",interaction.clientPort());r.addProperty("custom_data",interaction.customData().orElse(null));
                    interaction.httpDetails().ifPresent(h->r.add("http_evidence",collaboratorHttpEvidence(interaction,h.requestResponse())));
                    interaction.dnsDetails().ifPresent(d->{r.addProperty("dns_type",d.queryType().name());r.addProperty("dns_base64",Base64.getEncoder().encodeToString(d.query().getBytes()));});
                    interaction.smtpDetails().ifPresent(d->{r.addProperty("smtp_protocol",d.protocol().name());r.addProperty("smtp_conversation",d.conversation());});return r;});
            }
            case "burp_websocket_history": {
                var rows=api.proxy().webSocketHistory();
                if(a.has("index")) {int index=num(a,"index",-1);if(index<0||index>=rows.size())throw new Failure("INVALID_ARGUMENT");var item=rows.get(index);byte[] data=item.payload().getBytes();int offset=num(a,"payload_offset",0),length=num(a,"payload_length",4096);if(offset<0||offset>data.length||length<1||length>262144)throw new Failure("INVALID_ARGUMENT");int end=(int)Math.min(data.length,(long)offset+length);JsonObject r=obj();r.addProperty("id",item.id());r.addProperty("timestamp",item.time().toString());r.addProperty("total_length",data.length);r.addProperty("sha256",TrafficExtension.sha(data));r.addProperty("start",offset);r.addProperty("end",end);r.addProperty("base64",Base64.getEncoder().encodeToString(Arrays.copyOfRange(data,offset,end)));r.addProperty("complete",offset==0&&end==data.length);return r;}
                return page(a,rows.size(),i->{var item=rows.get(i);JsonObject r=obj();r.addProperty("id",item.id());r.addProperty("connection_id",item.webSocketId());r.addProperty("direction",item.direction().name());r.addProperty("timestamp",item.time().toString());r.addProperty("payload_size",item.payload().length());return r;});
            }
            default: throw new Failure("CAPABILITY_UNAVAILABLE");
        }
    }
    /**
     * Evidence reference for one Collaborator HTTP interaction. Polling returns the full interaction list each
     * time, so without this every poll re-imported the same exchange as a new record.
     */
    JsonObject collaboratorHttpEvidence(Interaction interaction, HttpRequestResponse rr) {
        // Interaction IDs identify the payload, shared by its DNS/HTTP hits; add time and client to separate hits.
        String key=interaction.id()+"|"+interaction.type()+"|"+interaction.timeStamp()+"|"+interaction.clientIp().getHostAddress()+"|"+interaction.clientPort();
        synchronized(collaboratorEvidence) {
            JsonObject ref=collaboratorEvidence.get(key);
            if(ref==null || !owner.retained(ref.get("request_id").getAsString(),ref.get("revision").getAsInt())) {
                ref=owner.retainExchange(rr.request(),rr.response(),"collaborator",null,null,null);
                collaboratorEvidence.remove(key); collaboratorEvidence.put(key,ref);
                while(collaboratorEvidence.size()>4096) collaboratorEvidence.remove(collaboratorEvidence.keySet().iterator().next());
            }
            return ref.deepCopy();
        }
    }
    public void close() {
        closed=true;
        races.values().forEach(RaceEngine::cancel);   // stop dispatching remaining race requests on unload
        executor.shutdownNow();
        for(ScanTask scan:scans.values())try{scan.delete();}catch(Exception ignored){}
        scans.clear();
    }
}
