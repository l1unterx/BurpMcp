package traffic;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.collaborator.*;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.repeater.Repeater;
import burp.api.montoya.scope.Scope;
import com.google.gson.*;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.time.ZonedDateTime;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.*;
import java.util.function.BiFunction;

/** Exercises real operation dispatch with Burp interface doubles; sends no network traffic. */
public final class ActionsHarness {
    static <T> T proxy(Class<T> type, BiFunction<String,Object[],Object> f) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(),new Class<?>[]{type},(p,m,a)->f.apply(m.getName(),a)));
    }
    static JsonObject call(BurpActions actions,String tool,String args) {
        JsonObject envelope=new JsonObject();envelope.addProperty("tool",tool);envelope.add("args",JsonParser.parseString(args));
        return actions.dispatch(envelope);
    }
    static JsonObject done(BurpActions actions,String id) throws Exception {
        for(int i=0;i<500;i++) {
            JsonObject r=call(actions,"burp_task","{\"operation_id\":\""+id+"\"}");
            String state=r.get("state").getAsString();
            if(state.equals("completed")||state.equals("failed"))return r;
            Thread.sleep(10);
        }
        throw new AssertionError("Job did not finish");
    }
    public static void main(String[] ignored) throws Exception {
        TrafficExtension ext=new TrafficExtension();
        AtomicInteger sends=new AtomicInteger(),tabs=new AtomicInteger();
        AtomicBoolean inScope=new AtomicBoolean(true);
        byte[] raw="GET /resource?id=1&id=2 HTTP/1.1\r\nAuthorization: Bearer synthetic-token\r\n\r\n".getBytes(StandardCharsets.UTF_8);
        byte[] reply="HTTP/1.1 200 OK\r\nSet-Cookie: sid=synthetic-secret\r\n\r\ncomplete response".getBytes(StandardCharsets.UTF_8);
        HttpService service=CaptureHarness.proxy(HttpService.class,n->switch(n){case "host"->"example.test";case "port"->443;case "secure"->true;default->null;});
        HttpRequest request=CaptureHarness.proxy(HttpRequest.class,n->n.equals("httpService")?service:CaptureHarness.msg(n,raw));
        HttpResponse response=CaptureHarness.proxy(HttpResponse.class,n->CaptureHarness.msg(n,reply));
        Repeater repeater=proxy(Repeater.class,(n,a)->{assert n.equals("sendToRepeater");assert a[0]==request;tabs.incrementAndGet();return null;});
        Scope scope=proxy(Scope.class,(n,a)->switch(n){case "isInScope"->inScope.get();case "includeInScope"->{inScope.set(true);yield null;}case "excludeFromScope"->{inScope.set(false);yield null;}default->null;});
        MontoyaApi api=CaptureHarness.proxy(MontoyaApi.class,n->switch(n){case "repeater"->repeater;case "scope"->scope;default->null;});
        BurpActions actions=new BurpActions(ext,api) {
            @Override HttpRequest request(JsonObject input){return request;}
            @Override boolean professional(){return false;}
            @Override HttpRequestResponse send(HttpRequest r,JsonObject a){
                sends.incrementAndGet();return CaptureHarness.proxy(HttpRequestResponse.class,n->switch(n){case "request"->request;case "response"->response;default->null;});
            }
        };
        try {
            String handoff="{\"operation_id\":\"repeater-1\",\"tool\":\"repeater\",\"request\":{}}";
            call(actions,"burp_send_to_tool",handoff);
            assert done(actions,"repeater-1").get("state").getAsString().equals("completed");
            assert tabs.get()==1 && sends.get()==0 : "Opening Repeater must not send";
            call(actions,"burp_send_to_tool",handoff);
            assert tabs.get()==1 : "Same operation must not create another tab";
            String send="{\"operation_id\":\"request-1\",\"request\":{}}";
            call(actions,"burp_send_request",send);call(actions,"burp_send_request",send);
            JsonObject job=done(actions,"request-1");assert job.get("state").getAsString().equals("completed") : job;
            assert sends.get()==1 : "Duplicate call must not repeat network effect";
            JsonObject result=job.getAsJsonObject("result");
            var record=ext.findRecord(result.get("request_id").getAsString(),result.get("revision").getAsInt());
            assert Arrays.equals(record.request.raw,raw) && Arrays.equals(record.response.raw,reply) : "Evidence changed";
            java.time.Instant observed=java.time.Instant.parse("2026-01-01T00:00:00Z");
            JsonObject pending=ext.retainExchange(request,null,"repeater",observed,null,"repeater:42");
            var pendingRecord=ext.findRecord(pending.get("request_id").getAsString(),pending.get("revision").getAsInt());
            assert pendingRecord.response.meta.get("state").getAsString().equals("pending");
            JsonObject received=ext.retainExchange(request,response,"repeater",null,observed.plusSeconds(1),"repeater:42");
            var completed=ext.findRecord(received.get("request_id").getAsString(),received.get("revision").getAsInt());
            assert pending.get("request_id").equals(received.get("request_id"));
            assert pendingRecord.response.raw==null && Arrays.equals(completed.response.raw,reply);
            assert completed.meta.get("timestamp").getAsString().equals(observed.toString());
            JsonObject conflict=call(actions,"burp_send_request","{\"operation_id\":\"request-1\",\"request\":{},\"timeout_ms\":2000}");
            assert conflict.get("error").getAsString().equals("OPERATION_ID_CONFLICT");
            inScope.set(false);
            call(actions,"burp_send_request","{\"operation_id\":\"request-2\",\"request\":{}}");
            assert done(actions,"request-2").getAsJsonObject("result").get("error").getAsString().equals("OUT_OF_SCOPE");
            assert sends.get()==1;
            call(actions,"burp_scope","{\"operation_id\":\"scope-001\",\"action\":\"include\",\"url\":\"https://example.test/\"}");
            assert done(actions,"scope-001").get("state").getAsString().equals("completed");assert inScope.get();
            call(actions,"burp_scan","{\"operation_id\":\"scan-001\",\"kind\":\"crawl\",\"urls\":[\"https://example.test/\"]}");
            assert done(actions,"scan-001").getAsJsonObject("result").get("error").getAsString().equals("PROFESSIONAL_REQUIRED");
            assert call(actions,"burp_send_request","{\"request\":{}}").get("error").getAsString().equals("INVALID_OPERATION_ID");
            assert call(actions,"burp_task","{\"operation_id\":\"unknown-1\"}").get("error").getAsString().equals("OPERATION_NOT_FOUND");

            // Changing only the output budget is not an argument conflict and does not repeat the operation.
            String budgeted="{\"operation_id\":\"budget-0001\",\"tool\":\"repeater\",\"request\":{},\"max_output_bytes\":2048}";
            call(actions,"burp_send_to_tool",budgeted);done(actions,"budget-0001");
            int tabsBefore=tabs.get();
            JsonObject sameJob=call(actions,"burp_send_to_tool",budgeted.replace("2048","4096"));
            assert !sameJob.has("error") && sameJob.get("operation_id").getAsString().equals("budget-0001") : sameJob;
            assert tabs.get()==tabsBefore : "a budget-only change must not repeat the operation";

            // Old finished jobs are compacted to ID + final state; a repeat never re-executes.
            BurpActions ledger=new BurpActions(ext,api) {
                @Override HttpRequest request(JsonObject input){return request;}
                @Override boolean professional(){return false;}
            };
            ledger.liveJobLimit=2; ledger.jobLimit=4;
            try {
                for(int i=1;i<=4;i++){call(ledger,"burp_send_to_tool","{\"operation_id\":\"ledger-000"+i+"\",\"tool\":\"repeater\",\"request\":{}}");done(ledger,"ledger-000"+i);}
                JsonObject expired=call(ledger,"burp_task","{\"operation_id\":\"ledger-0001\"}");
                assert expired.get("state").getAsString().equals("completed") && expired.get("result_expired").getAsBoolean() && !expired.has("result") : expired;
                int beforeRepeat=tabs.get();
                JsonObject repeat=call(ledger,"burp_send_to_tool","{\"operation_id\":\"ledger-0001\",\"tool\":\"repeater\",\"request\":{}}");
                assert repeat.get("result_expired").getAsBoolean() && tabs.get()==beforeRepeat : "a compacted operation must never re-execute";
                assert call(ledger,"burp_send_to_tool","{\"operation_id\":\"ledger-0001\",\"tool\":\"intruder\",\"request\":{}}").get("error").getAsString().equals("OPERATION_ID_CONFLICT");
                assert call(ledger,"burp_send_to_tool","{\"operation_id\":\"ledger-0005\",\"tool\":\"repeater\",\"request\":{}}").get("error").getAsString().equals("OPERATION_LIMIT");
            } finally { ledger.close(); }

            // A full queue rejects without recording the ID, so the same operation can be resubmitted.
            CountDownLatch release=new CountDownLatch(1); AtomicInteger slowTabs=new AtomicInteger();
            Repeater slowRepeater=proxy(Repeater.class,(n,a)->{try{release.await();}catch(InterruptedException e){Thread.currentThread().interrupt();}slowTabs.incrementAndGet();return null;});
            MontoyaApi slowApi=CaptureHarness.proxy(MontoyaApi.class,n->n.equals("repeater")?slowRepeater:null);
            BurpActions busy=new BurpActions(ext,slowApi) {
                @Override HttpRequest request(JsonObject input){return request;}
                @Override boolean professional(){return false;}
            };
            try {
                // One running job plus a full 16-slot queue.
                for(int i=0;i<17;i++) assert !call(busy,"burp_send_to_tool","{\"operation_id\":\"queue-"+(1000+i)+"\",\"tool\":\"repeater\",\"request\":{}}").has("error");
                String overflow="{\"operation_id\":\"queue-overflow\",\"tool\":\"repeater\",\"request\":{}}";
                JsonObject rejected=call(busy,"burp_send_to_tool",overflow);
                assert rejected.get("error").getAsString().equals("BUSY") : rejected;
                assert call(busy,"burp_task","{\"operation_id\":\"queue-overflow\"}").get("error").getAsString().equals("OPERATION_NOT_FOUND") : "a rejected operation must not be recorded";
                release.countDown();
                for(int i=0;i<17;i++) done(busy,"queue-"+(1000+i));
                call(busy,"burp_send_to_tool",overflow);
                assert done(busy,"queue-overflow").get("state").getAsString().equals("completed");
                assert slowTabs.get()==18;
            } finally { release.countDown(); busy.close(); }

            // Repeated Collaborator polls reuse the evidence already imported for an interaction.
            HttpRequestResponse exchange=CaptureHarness.proxy(HttpRequestResponse.class,n->switch(n){case "request"->request;case "response"->response;default->null;});
            HttpDetails details=CaptureHarness.proxy(HttpDetails.class,n->n.equals("requestResponse")?exchange:null);
            InteractionId payloadId=CaptureHarness.proxy(InteractionId.class,n->n.equals("toString")?"synthetic-payload":null);
            ZonedDateTime when=ZonedDateTime.parse("2026-01-01T00:00:00Z");
            Interaction hit=CaptureHarness.proxy(Interaction.class,n->switch(n){
                case "id"->payloadId;case "type"->InteractionType.HTTP;case "timeStamp"->when;case "clientIp"->InetAddress.getLoopbackAddress();
                case "clientPort"->40000;case "customData","dnsDetails","smtpDetails"->Optional.empty();case "httpDetails"->Optional.of(details);default->null;});
            CollaboratorClient client=CaptureHarness.proxy(CollaboratorClient.class,n->n.equals("getAllInteractions")?List.of(hit):null);
            BurpActions pro=new BurpActions(ext,api) {
                @Override boolean professional(){return true;}
                @Override synchronized CollaboratorClient collaborator(){return client;}
            };
            try {
                JsonObject firstPoll=call(pro,"burp_collaborator","{\"action\":\"poll\"}");
                int retained=ext.revisions.size();
                JsonObject secondPoll=call(pro,"burp_collaborator","{\"action\":\"poll\"}");
                assert ext.revisions.size()==retained : "repeated polls must not re-import the same interaction";
                JsonElement firstRef=firstPoll.getAsJsonArray("items").get(0).getAsJsonObject().get("http_evidence");
                assert firstRef!=null && firstRef.equals(secondPoll.getAsJsonArray("items").get(0).getAsJsonObject().get("http_evidence")) : secondPoll;
            } finally { pro.close(); }
        } finally { actions.close(); ext.close(); }
        System.out.println("Action dispatch checks passed");
    }
}
