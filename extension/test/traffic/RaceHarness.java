package traffic;

import com.sun.net.httpserver.HttpServer;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Deterministic concurrency test for RaceEngine, driven against an embedded mock HTTP server.
 * No Burp / Montoya required. Run: javac + java traffic.RaceHarness (see scripts/check.py note).
 *
 * Covers spec §8 engine behaviors: barrier/burst/ramp, configurable concurrency, multiple
 * iterations, per-worker mutations + independent copies, timing/skew, partial results on
 * timeout, cancellation, response comparison, duplicate detection, invariant marker hits, and
 * failed-worker isolation. BurpActions-level wiring (request build, 3-phase, evidence IDs) is
 * validated by the Python adapter tests and, finally, by the live-Burp smoke test.
 */
public final class RaceHarness {
    static int passed = 0, failed = 0;
    static void check(String name, boolean ok) {
        if (ok) { passed++; System.out.println("  ok   " + name); }
        else { failed++; System.out.println("  FAIL " + name); }
    }

    public static void main(String[] args) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        AtomicInteger hits = new AtomicInteger();
        // echoes the request body; sleeps a little so concurrency is observable
        server.createContext("/", exchange -> {
            hits.incrementAndGet();
            byte[] in = exchange.getRequestBody().readAllBytes();
            try { Thread.sleep(40); } catch (InterruptedException ignored) { }
            byte[] out = ("echo:" + new String(in, StandardCharsets.UTF_8)).getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, out.length);
            try (OutputStream os = exchange.getResponseBody()) { os.write(out); }
        });
        // a context that always 500s, to exercise a failing worker
        server.createContext("/boom", exchange -> { exchange.sendResponseHeaders(500, -1); exchange.close(); });
        server.setExecutor(java.util.concurrent.Executors.newCachedThreadPool());
        server.start();
        int port = server.getAddress().getPort();
        String base = "http://127.0.0.1:" + port + "/";

        HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
        RaceEngine.Sender echo = (worker, bytes) -> {
            try {
                HttpResponse<byte[]> resp = client.send(
                    HttpRequest.newBuilder(URI.create(base)).timeout(Duration.ofSeconds(5))
                        .POST(HttpRequest.BodyPublishers.ofByteArray(bytes)).build(),
                    HttpResponse.BodyHandlers.ofByteArray());
                return new RaceEngine.Sent(resp.statusCode(), resp.body(), "handle-" + worker);
            } catch (Exception e) { return RaceEngine.Sent.failure(e.getClass().getSimpleName()); }
        };

        try {
            // 1 + 3 + 8 + 11 + 12: barrier, configurable concurrency, timing/skew, comparison, duplicates
            RaceEngine.Config c = cfg("barrier", 10, 1, 10, bytesList("same"));
            List<RaceEngine.Result> r = new RaceEngine().run(c, echo);
            check("barrier: all 10 dispatched & 200", r.size() == 10 && r.stream().allMatch(x -> x.status == 200 && !x.error));
            check("barrier: single distinct body hash (duplicate detection)", distinctHashes(r).size() == 1);
            check("barrier: dispatch skew computed (>=0)", RaceEngine.dispatchSkewMs(r) >= 0.0);

            // 2: burst
            RaceEngine.Config cb = cfg("burst", 8, 1, 8, bytesList("b"));
            check("burst: all complete", new RaceEngine().run(cb, echo).stream().allMatch(x -> x.status == 200));

            // 4: multiple iterations
            RaceEngine.Config ci = cfg("barrier", 4, 3, 4, bytesList("x"));
            check("iterations: 3 rounds x 4 = 12 results", new RaceEngine().run(ci, echo).size() == 12);

            // 5 + 6: per-worker mutations + independent copies
            RaceEngine.Config cm = cfg("barrier", 3, 1, 3, bytesList("A", "B", "C"));
            List<RaceEngine.Result> rm = new RaceEngine().run(cm, echo);
            Set<String> hashes = distinctHashes(rm);
            check("mutations: 3 distinct bodies across workers", hashes.size() == 3);
            check("mutations: variant index assigned per worker", rm.stream().map(x -> x.variant).distinct().count() == 3);

            // 14: invariant marker hits (coupon redeemed > once style: count responses containing marker)
            RaceEngine.Config cmk = cfg("barrier", 5, 1, 5, bytesList("COUPON"));
            cmk.markers = List.of("echo:COUPON");
            List<RaceEngine.Result> rmk = new RaceEngine().run(cmk, echo);
            long markerCount = rmk.stream().filter(x -> x.markerHits.contains("echo:COUPON")).count();
            check("invariant: marker counted on all 5 echoed responses", markerCount == 5);

            // 16: failed worker isolation — one worker hits /boom (500), others still 200
            RaceEngine.Sender mixed = (worker, bytes) -> {
                String path = worker == 0 ? "/boom" : "/";
                try {
                    HttpResponse<byte[]> resp = client.send(
                        HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).timeout(Duration.ofSeconds(5))
                            .POST(HttpRequest.BodyPublishers.ofByteArray(bytes)).build(),
                        HttpResponse.BodyHandlers.ofByteArray());
                    return new RaceEngine.Sent(resp.statusCode(), resp.body(), "h");
                } catch (Exception e) { return RaceEngine.Sent.failure(e.getClass().getSimpleName()); }
            };
            List<RaceEngine.Result> rf = new RaceEngine().run(cfg("barrier", 4, 1, 4, bytesList("y")), mixed);
            check("failed worker isolated: worker0=500, others=200",
                rf.get(0).status == 500 && rf.stream().filter(x -> x.worker != 0).allMatch(x -> x.status == 200));

            // 10: cancellation — cancel before run; all workers report CANCELLED, none sent
            RaceEngine cancelEngine = new RaceEngine();
            cancelEngine.cancel();
            List<RaceEngine.Result> rc = cancelEngine.run(cfg("barrier", 1, 1, 1, bytesList("z")), echo);
            check("cancel: nothing executed after cancel", rc.isEmpty() || rc.stream().noneMatch(x -> x.status == 200));

            // 9: partial results after overall timeout — tiny deadline vs 40ms server
            RaceEngine.Config ct = cfg("barrier", 2, 8, 2, bytesList("slow"));
            ct.overallDeadlineMs = 120;     // < 8 rounds * ~40ms server sleep -> stops early
            List<RaceEngine.Result> rt = new RaceEngine().run(ct, echo);
            check("partial: fewer than full 10 results after deadline", rt.size() < 10);

            // ceiling enforcement
            boolean rejected = false;
            try { RaceEngine.validate(cfg("barrier", 999, 1, 1, bytesList("q"))); } catch (IllegalArgumentException e) { rejected = true; }
            check("ceiling: concurrency 999 rejected", rejected);

            // barrier must be rejected (NOT silently downgraded) when concurrency < requests_per_round
            boolean barrierRejected = false;
            try { RaceEngine.validate(cfg("barrier", 2, 1, 5, bytesList("q"))); } catch (IllegalArgumentException e) { barrierRejected = true; }
            check("barrier: concurrency<requests_per_round rejected explicitly (no silent downgrade)", barrierRejected);
            // the same shape is allowed under burst (concurrency < n is its purpose)
            boolean burstOk = true;
            try { RaceEngine.validate(cfg("burst", 2, 1, 5, bytesList("q"))); } catch (IllegalArgumentException e) { burstOk = false; }
            check("burst: concurrency<requests_per_round allowed", burstOk);
        } finally {
            server.stop(0);
        }

        System.out.println("\nRaceHarness: " + passed + " passed, " + failed + " failed");
        if (failed > 0) System.exit(1);
    }

    static RaceEngine.Config cfg(String mode, int concurrency, int iterations, int rpr, List<byte[]> variants) {
        RaceEngine.Config c = new RaceEngine.Config();
        c.mode = mode; c.concurrency = concurrency; c.iterations = iterations; c.requestsPerRound = rpr;
        c.variants = variants; c.perRequestTimeoutMs = 5000; c.overallDeadlineMs = 30000;
        return c;
    }
    static List<byte[]> bytesList(String... s) {
        List<byte[]> out = new ArrayList<>();
        for (String x : s) out.add(x.getBytes(StandardCharsets.UTF_8));
        return out;
    }
    static Set<String> distinctHashes(List<RaceEngine.Result> r) {
        Set<String> h = new HashSet<>();
        for (RaceEngine.Result x : r) if (x.bodyHash != null) h.add(x.bodyHash);
        return h;
    }
}
