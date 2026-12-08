package traffic;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.BrokenBarrierException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Concurrency core for burp_race. HONEST SCOPE: this is CLIENT-SIDE barrier-synchronized
 * concurrent replay. It releases N prepared requests together and measures client dispatch skew.
 * It is NOT a single-packet / last-byte-synchronized attack — Burp's Montoya HTTP API sends each
 * request atomically and exposes no final-byte flush control, so true server-side simultaneity
 * (Turbo Intruder's single-packet attack) is out of reach here. Treat tight TOCTOU windows that
 * this cannot trigger as a job for Turbo Intruder, not a negative result.
 *
 * The engine is deliberately Montoya-free: it drives an injected {@link Sender}, so the real
 * extension wires a Montoya-backed sender while the test harness wires a local mock HTTP server.
 * Server-side ceilings are enforced here, never trusted from the caller.
 */
public final class RaceEngine {
    public static final int MAX_CONCURRENCY = 64;
    public static final int MAX_ITERATIONS = 20;
    public static final int MAX_REQUESTS_PER_ROUND = 128;
    public static final int MAX_TOTAL_REQUESTS = 1000;

    /** One send, injected. {@code worker} is the 0-based worker index; {@code bytes} is its own copy. */
    public interface Sender {
        Sent send(int worker, byte[] bytes) throws Exception;
    }

    /** Result of one send. {@code handle} is opaque evidence (a Montoya HttpRequestResponse in prod). */
    public static final class Sent {
        public final int status;
        public final byte[] body;
        public final Object handle;
        public final boolean error;
        public final String errorKind;

        public Sent(int status, byte[] body, Object handle) { this(status, body, handle, false, null); }
        private Sent(int status, byte[] body, Object handle, boolean error, String errorKind) {
            this.status = status; this.body = body; this.handle = handle; this.error = error; this.errorKind = errorKind;
        }
        public static Sent failure(String kind) { return new Sent(0, null, null, true, kind == null ? "SEND_FAILED" : kind); }
    }

    public static final class Config {
        public int concurrency = 1;
        public int iterations = 1;
        public int requestsPerRound = 1;
        public String mode = "barrier";          // barrier | burst | ramp
        public long perRequestTimeoutMs = 15000;
        public long overallDeadlineMs = 60000;
        public long rampStepMs = 5;
        // Each variant is a COMPLETE, well-formed raw request; its Content-Length must match its
        // own body. The Montoya-backed Sender rebuilds an HttpRequest from these bytes, so a wrong
        // Content-Length yields a malformed/short-read request — the caller (mutation builder) owns
        // recomputing it when a mutation changes the body length. (No `reuseConnections` knob: it
        // did nothing — Montoya governs real connection reuse — so it was removed rather than imply
        // a control the engine does not have.)
        public List<byte[]> variants = new ArrayList<>();  // independent request copies; worker i -> i % size
        public List<String> markers = new ArrayList<>();   // substrings whose per-response presence is recorded
    }

    public static final class Result {
        public int worker, round, sequence, variant, status, bodyLen;
        public long dispatchNanos, completeNanos;
        public double durationMs;
        public String bodyHash;
        public boolean error;
        public String errorKind;
        public Object handle;
        public final Set<String> markerHits = new LinkedHashSet<>();
    }

    private volatile boolean cancelled = false;
    public void cancel() { cancelled = true; }
    public boolean cancelled() { return cancelled; }

    /** Validate ceilings; throws IllegalArgumentException on violation (server-side, not trusted). */
    public static void validate(Config c) {
        if (c.concurrency < 1 || c.concurrency > MAX_CONCURRENCY) throw new IllegalArgumentException("concurrency 1.." + MAX_CONCURRENCY);
        if (c.iterations < 1 || c.iterations > MAX_ITERATIONS) throw new IllegalArgumentException("iterations 1.." + MAX_ITERATIONS);
        if (c.requestsPerRound < 1 || c.requestsPerRound > MAX_REQUESTS_PER_ROUND) throw new IllegalArgumentException("requests_per_round 1.." + MAX_REQUESTS_PER_ROUND);
        if (c.iterations * c.requestsPerRound > MAX_TOTAL_REQUESTS) throw new IllegalArgumentException("iterations*requests_per_round exceeds " + MAX_TOTAL_REQUESTS);
        if (!Set.of("barrier", "burst", "ramp").contains(c.mode)) throw new IllegalArgumentException("mode barrier|burst|ramp");
        // A true barrier releases all n requests of a round together, so it needs a thread per
        // request. Rather than SILENTLY degrade to no-barrier when concurrency < n, reject it
        // explicitly: the caller must raise concurrency or choose `burst` (which is designed for
        // concurrency < n). This guarantees barrier synchronization is never quietly disabled.
        if (c.mode.equals("barrier") && c.concurrency < c.requestsPerRound)
            throw new IllegalArgumentException("barrier mode needs concurrency >= requests_per_round "
                + "(use mode=burst for concurrency < requests_per_round)");
        if (c.variants.isEmpty()) throw new IllegalArgumentException("at least one request variant required");
        if (c.perRequestTimeoutMs < 100 || c.perRequestTimeoutMs > 120000) throw new IllegalArgumentException("per-request timeout 100..120000ms");
        if (c.overallDeadlineMs < 100 || c.overallDeadlineMs > 600000) throw new IllegalArgumentException("overall deadline 100..600000ms");
    }

    /**
     * Run the experiment. Returns every attempted request's result (including workers that errored
     * or were cancelled), so partial results are preserved on timeout/cancel. Never throws for a
     * single failed worker — only for a ceiling violation (via {@link #validate}).
     */
    public List<Result> run(Config c, Sender sender) throws InterruptedException {
        validate(c);
        List<Result> all = Collections.synchronizedList(new ArrayList<>());
        long deadline = System.nanoTime() + c.overallDeadlineMs * 1_000_000L;
        int seq = 0;
        ThreadFactory tf = r -> { Thread t = new Thread(r, "burp-race"); t.setDaemon(true); return t; };

        for (int round = 0; round < c.iterations; round++) {
            if (cancelled || System.nanoTime() >= deadline) break;
            int n = c.requestsPerRound;
            List<Result> round_ = new ArrayList<>(n);
            for (int i = 0; i < n; i++) {
                Result r = new Result();
                r.round = round; r.worker = i; r.sequence = seq++;
                r.variant = i % c.variants.size();
                round_.add(r);
            }
            int poolSize = Math.min(c.concurrency, n);
            ExecutorService pool = Executors.newFixedThreadPool(poolSize, tf);
            // validate() guarantees concurrency >= n for barrier mode, so poolSize == n and the
            // barrier is always applied. The poolSize>=n guard is purely defensive (a barrier of n
            // with poolSize<n would deadlock); it is NEVER a silent downgrade — that is rejected
            // up front in validate().
            final CyclicBarrier barrier = (c.mode.equals("barrier") && poolSize >= n) ? new CyclicBarrier(n) : null;
            CountDownLatch done = new CountDownLatch(n);
            for (int i = 0; i < n; i++) {
                final Result r = round_.get(i);
                final byte[] bytes = c.variants.get(r.variant).clone();   // independent copy per worker
                final boolean ramp = c.mode.equals("ramp");
                pool.submit(() -> {
                    try {
                        if (barrier != null) {
                            try { barrier.await(c.perRequestTimeoutMs, TimeUnit.MILLISECONDS); }
                            catch (BrokenBarrierException | TimeoutException be) { r.error = true; r.errorKind = "BARRIER_" + be.getClass().getSimpleName(); return; }
                        } else if (ramp) {
                            Thread.sleep(c.rampStepMs * r.worker);
                        }
                        if (cancelled) { r.error = true; r.errorKind = "CANCELLED"; return; }
                        r.dispatchNanos = System.nanoTime();
                        Sent s = sender.send(r.worker, bytes);
                        r.completeNanos = System.nanoTime();
                        r.durationMs = (r.completeNanos - r.dispatchNanos) / 1_000_000.0;
                        if (s == null || s.error) { r.error = true; r.errorKind = s == null ? "NULL_RESULT" : s.errorKind; return; }
                        r.status = s.status;
                        r.handle = s.handle;
                        byte[] body = s.body == null ? new byte[0] : s.body;
                        r.bodyLen = body.length;
                        r.bodyHash = sha256(body);
                        String text = new String(body, StandardCharsets.UTF_8);
                        for (String m : c.markers) if (!m.isEmpty() && text.contains(m)) r.markerHits.add(m);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt(); r.error = true; r.errorKind = "INTERRUPTED";
                    } catch (Exception e) {
                        r.error = true; r.errorKind = e.getClass().getSimpleName();
                    } finally {
                        done.countDown();
                    }
                });
            }
            // bounded wait: a stuck round cannot hang the experiment past the overall deadline
            long waitMs = Math.max(1, (deadline - System.nanoTime()) / 1_000_000L) + c.perRequestTimeoutMs;
            // finally: an interrupt (extension unload) must not leave this round's worker threads behind.
            try { done.await(waitMs, TimeUnit.MILLISECONDS); }
            finally { pool.shutdownNow(); }
            all.addAll(round_);
        }
        return all;
    }

    /** Max client-side dispatch skew (ms) among successfully-dispatched requests in a round. */
    public static double dispatchSkewMs(List<Result> round) {
        long min = Long.MAX_VALUE, max = Long.MIN_VALUE;
        for (Result r : round) {
            if (r.error || r.dispatchNanos == 0) continue;
            min = Math.min(min, r.dispatchNanos);
            max = Math.max(max, r.dispatchNanos);
        }
        return max < min ? 0.0 : (max - min) / 1_000_000.0;
    }

    public static String sha256(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] d = md.digest(data == null ? new byte[0] : data);
            StringBuilder sb = new StringBuilder(64);
            for (byte b : d) sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
            return sb.toString();
        } catch (Exception e) {
            return "sha-unavailable";
        }
    }
}
