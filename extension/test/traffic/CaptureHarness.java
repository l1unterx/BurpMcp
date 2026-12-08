package traffic;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.scope.Scope;
import com.google.gson.JsonObject;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZonedDateTime;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;

/** Tests actual ingestion and retention using interface doubles, not a running Burp. */
public final class CaptureHarness {
    /** Message byte reads requested from the doubles; proves settled entries are not re-read. */
    static final AtomicInteger byteReads = new AtomicInteger();
    static <T> T proxy(Class<T> type, Function<String,Object> f) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, (p,m,a) -> f.apply(m.getName())));
    }
    static ByteArray bytes(byte[] data) {
        return proxy(ByteArray.class, name -> switch(name) { case "length" -> data.length; case "getBytes" -> data.clone(); default -> null; });
    }
    static Object msg(String name, byte[] raw) { return msg(name, raw, true); }
    static Object msg(String name, byte[] raw, boolean inScope) {
        int offset = new String(raw,StandardCharsets.ISO_8859_1).indexOf("\r\n\r\n")+4;
        return switch(name) {
            case "toByteArray" -> { byteReads.incrementAndGet(); yield bytes(raw); }
            case "bodyOffset" -> offset;
            case "body" -> bytes(Arrays.copyOfRange(raw,offset,raw.length));
            case "headers" -> List.of(proxy(HttpHeader.class, n -> n.equals("name") ? "Authorization" : "Bearer synthetic-token"));
            case "httpVersion" -> "HTTP/1.1";
            case "method" -> "GET";
            case "path" -> "/resource?id=1&id=2";
            case "url" -> "https://example.test/resource?id=1&id=2";
            case "isInScope" -> inScope;
            case "statusCode" -> (short)200;
            default -> null;
        };
    }
    static ProxyHttpRequestResponse history(int id, AtomicReference<byte[]> response) { return history(id, response, new AtomicBoolean(true)); }
    static ProxyHttpRequestResponse history(int id, AtomicReference<byte[]> response, AtomicBoolean scope) {
        byte[] raw = "GET /resource?id=1&id=2 HTTP/1.1\r\nAuthorization: Bearer synthetic-token\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        return proxy(ProxyHttpRequestResponse.class, name -> switch(name) {
            case "id" -> id;
            case "finalRequest" -> proxy(HttpRequest.class, n -> msg(n,raw,scope.get()));
            case "hasResponse" -> response.get()!=null;
            case "originalResponse" -> proxy(HttpResponse.class, n -> msg(n,response.get()));
            case "time" -> ZonedDateTime.parse("2026-01-01T00:00:00Z");
            case "httpService" -> proxy(HttpService.class, n -> switch(n) { case "host" -> "example.test"; case "port" -> 443; case "secure" -> true; default -> null; });
            default -> null;
        });
    }
    static byte[] ascii(String text) { return text.getBytes(StandardCharsets.US_ASCII); }
    public static void main(String[] args) {
        System.setProperty("burp.traffic.maxRecords","2");
        TrafficExtension ext = new TrafficExtension();
        AtomicReference<byte[]> response = new AtomicReference<>();
        ext.ingest(history(1,response));
        var first = ext.latest.get(1);
        ext.ingest(history(1,response));
        assert ext.revisions.size()==1 : "unchanged ingestion must not create a revision";
        assert ext.reusedMessageHashes == 1 : "unchanged request should reuse its verified hash";
        assert first.meta.get("timestamp").getAsString().equals("2026-01-01T00:00:00Z");
        response.set(ascii("HTTP/1.1 200 OK\r\n\r\ncomplete response"));
        ext.ingest(history(1,response));
        assert ext.latest.get(1).revision>first.revision;
        assert first.response.raw==null : "old revision must stay immutable";
        assert ext.latest.get(1).response.raw!=null;
        var complete = ext.latest.get(1);
        ext.ingest(history(1,response));
        assert ext.latest.get(1) == complete : "unchanged full pair should retain its revision";
        assert ext.reusedMessageHashes == 4 : "both unchanged messages should reuse hashes";
        response.set(ascii("HTTP/1.1 200 OK\r\n\r\nmutated response!"));
        ext.ingest(history(1,response));
        assert ext.latest.get(1).revision > complete.revision : "a change before an entry settles is read on the next poll";
        assert !ext.latest.get(1).response.reusedHash : "changed bytes require a fresh hash";
        assert !ext.latest.get(1).response.meta.get("sha256").equals(complete.response.meta.get("sha256"));
        assert new String(complete.response.raw, StandardCharsets.US_ASCII).endsWith("complete response");
        ext.ingest(history(2,response));
        assert ext.latest.size()==2 : "equal timestamp must not overwrite";
        var snap=ext.dispatch("/snapshot",new JsonObject());
        assert snap.getAsJsonObject("coverage").get("evictions").getAsLong()==0;
        ext.scanErrors = 3;
        JsonObject frozen = new JsonObject(); frozen.addProperty("cursor",snap.get("cursor").getAsString());
        assert ext.dispatch("/snapshot",frozen).getAsJsonObject("coverage").get("scan_errors").getAsLong()==0 : "coverage must be frozen with the snapshot";
        ext.ingest(history(3,response));
        assert ext.latest.size()==2 && ext.evictionCount>0;
        JsonObject a = new JsonObject(); a.addProperty("cursor",snap.get("cursor").getAsString()); a.addProperty("offset",0);
        assert ext.dispatch("/snapshot",a).get("error").getAsString().equals("CURSOR_EXPIRED");
        assert ext.bytes<=ext.maxBytes;
        ext.close();
        assert ext.revisions.isEmpty();

        System.setProperty("burp.traffic.maxRecords","4");
        System.setProperty("burp.traffic.maxBytes","1048576");
        TrafficExtension saturated = new TrafficExtension();
        TrafficExtension.Record tool = new TrafficExtension.Record();
        tool.id = saturated.session + ":tool:1";
        tool.sourceId = -1;
        tool.revision = ++saturated.revisionSequence;
        tool.weight = 300000;
        tool.pinned = true;   // explicit MCP evidence (a send or import)
        tool.meta = new JsonObject();
        saturated.put(tool);
        byte[] large = new byte[400000];
        Arrays.fill(large, (byte)'a');
        byte[] prefix = ascii("HTTP/1.1 200 OK\r\n\r\n");
        System.arraycopy(prefix, 0, large, 0, prefix.length);
        AtomicReference<byte[]> largeResponse = new AtomicReference<>(large);
        for (int id = 10; id < 13; id++) saturated.ingest(history(id, largeResponse));
        assert saturated.evictionCount > 0 : "fixture must exceed the byte budget";
        assert saturated.latest.containsKey(-1) : "Proxy history must not evict explicit MCP evidence";
        long evictions = saturated.evictionCount;
        int revisions = saturated.revisionSequence;
        for (int pass = 0; pass < 3; pass++) {
            for (int id = 10; id < 13; id++) saturated.ingest(history(id, largeResponse));
        }
        assert saturated.evictionCount == evictions : "unchanged evicted history must not churn";
        assert saturated.revisionSequence == revisions : "unchanged evicted history must not gain revisions";
        large[large.length - 1] = (byte)'b';
        // Entry 10 has settled, so an ordinary poll skips it; the rolling verification pass reads it.
        saturated.ingest(history(10, largeResponse), true);
        assert saturated.revisionSequence == revisions + 1 : "changed evicted history must be captured";
        saturated.close();

        // Live tool callbacks are passive: a capture flood ages out oldest-first and never displaces explicit evidence.
        System.setProperty("burp.traffic.maxRecords","3");
        TrafficExtension mixed = new TrafficExtension();
        HttpService svc = proxy(HttpService.class, n -> switch(n) { case "host" -> "example.test"; case "port" -> 443; case "secure" -> true; default -> null; });
        byte[] raw = ascii("GET / HTTP/1.1\r\n\r\n");
        HttpRequest request = proxy(HttpRequest.class, n -> n.equals("httpService") ? svc : msg(n, raw));
        JsonObject explicit = mixed.retainExchange(request, null, "mcp_send", Instant.EPOCH, null, null);
        JsonObject oldest = mixed.retainExchange(request, null, "scanner", Instant.EPOCH, null, "scanner:1");
        for (int i = 2; i <= 4; i++) mixed.retainExchange(request, null, "scanner", Instant.EPOCH, null, "scanner:" + i);
        assert mixed.retained(explicit.get("request_id").getAsString(), explicit.get("revision").getAsInt()) : "explicit MCP evidence must outlive passive captures";
        assert !mixed.retained(oldest.get("request_id").getAsString(), oldest.get("revision").getAsInt()) : "the oldest passive capture is evicted first";
        JsonObject lookup = new JsonObject(); lookup.addProperty("id", oldest.get("request_id").getAsString());
        assert mixed.dispatch("/record", lookup).get("error").getAsString().equals("RECORD_EVICTED");
        lookup.addProperty("id", explicit.get("request_id").getAsString());
        assert mixed.dispatch("/record", lookup).get("revision").getAsInt() == explicit.get("revision").getAsInt();
        mixed.close();

        // Settled complete entries are skipped without reading message bytes.
        System.setProperty("burp.traffic.maxRecords","10");
        TrafficExtension settled = new TrafficExtension();
        AtomicReference<byte[]> finished = new AtomicReference<>(ascii("HTTP/1.1 200 OK\r\n\r\nsettled"));
        for (int i = 0; i < 1 + TrafficExtension.SETTLE_READS; i++) settled.ingest(history(5, finished));
        int reads = byteReads.get(), revision = settled.latest.get(5).revision;
        for (int i = 0; i < 5; i++) settled.ingest(history(5, finished));
        assert byteReads.get() == reads : "settled entries must not re-read message bytes";
        assert settled.skippedUnchangedReads == 5;
        finished.set(ascii("HTTP/1.1 200 OK\r\n\r\nchanged"));
        settled.ingest(history(5, finished), true);
        assert settled.latest.get(5).revision > revision : "rolling verification must capture a late change";
        // An entry waiting for its response is read every poll, so the response is imported when it arrives.
        AtomicReference<byte[]> pending = new AtomicReference<>();
        settled.ingest(history(6, pending));
        int pendingRevisions = settled.revisions.size();
        for (int i = 0; i < 3; i++) settled.ingest(history(6, pending));
        assert settled.latest.get(6).response.raw == null && settled.revisions.size() == pendingRevisions : "unchanged pending entry must not gain revisions";
        pending.set(ascii("HTTP/1.1 201 Created\r\n\r\n"));
        settled.ingest(history(6, pending));
        assert settled.latest.get(6).response.raw != null : "a newly recorded response must be imported";
        // Scope edits re-check settled entries cheaply, and a membership change creates a revision.
        AtomicBoolean scope = new AtomicBoolean(true);
        Scope scopeApi = proxy(Scope.class, n -> n.equals("isInScope") ? scope.get() : null);
        settled.api = proxy(MontoyaApi.class, n -> n.equals("scope") ? scopeApi : null);
        AtomicReference<byte[]> scoped = new AtomicReference<>(ascii("HTTP/1.1 200 OK\r\n\r\nscoped"));
        for (int i = 0; i < 1 + TrafficExtension.SETTLE_READS; i++) settled.ingest(history(7, scoped, scope));
        int scopedRevision = settled.latest.get(7).revision;
        settled.scopeGeneration.incrementAndGet();
        reads = byteReads.get();
        settled.ingest(history(7, scoped, scope));
        assert byteReads.get() == reads && settled.latest.get(7).revision == scopedRevision : "unchanged scope membership must not re-read";
        scope.set(false); settled.scopeGeneration.incrementAndGet();
        settled.ingest(history(7, scoped, scope));
        assert settled.latest.get(7).revision > scopedRevision : "a scope membership change must create a revision";
        assert !settled.latest.get(7).meta.get("in_scope").getAsBoolean();
        settled.close();
        System.out.println("Capture and retention checks passed");
    }
}
