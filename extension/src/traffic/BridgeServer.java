package traffic;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;

/**
 * Minimal HTTP/1.1 server for the loopback bridge, built on java.base alone. Burp's bundled Java
 * runtime does not include the jdk.httpserver module, so com.sun.net.httpserver cannot load there.
 *
 * Deliberately narrow: one request per connection (every response carries Connection: close),
 * origin-form targets, Content-Length bodies only (no chunked requests), bounded header size,
 * body size and read time, a bounded number of open connections, and at most {@code concurrency}
 * handlers running at once. Authentication, origin checks and routing stay in the handler.
 */
final class BridgeServer implements Closeable {
    static final int MAX_HEADER_BYTES = 16384;
    /** Largest body read for the handler (the /actions limit); a larger declared body arrives as null. */
    static final int MAX_BODY_BYTES = 1048576;
    static final int MAX_CONNECTIONS = 32;
    /** A request's line, headers and body must arrive within this; a handler slot is awaited as long. */
    static final int REQUEST_TIMEOUT_MS = 10000;
    /** Unread request bytes discarded after an early answer, so closing does not reset the client before it reads it. */
    static final long DRAIN_BYTES = 4L << 20;
    static final Set<String> SINGLETON_FIELDS = Set.of("host", "authorization", "content-length", "transfer-encoding", "expect");

    /** A parsed request. Header names are lower case; body is null when the declared length exceeds MAX_BODY_BYTES. */
    record Request(String method, String path, String query, Map<String, String> headers, byte[] body) {
        String header(String name) { return headers.get(name.toLowerCase(Locale.ROOT)); }
    }
    record Response(int status, byte[] body) {}
    interface Handler { Response handle(Request request); }

    private record Parsed(Request request, long unread) {}
    private static final class Malformed extends Exception {
        final int status; final String code;
        Malformed(int status, String code) { super(code, null, false, false); this.status = status; this.code = code; }
    }
    /** Fails reads once the request deadline passes, so a slow sender cannot hold a connection thread. */
    private static final class Deadline extends FilterInputStream {
        private final long end;
        Deadline(InputStream in, long end) { super(in); this.end = end; }
        private void check() throws SocketTimeoutException { if (System.nanoTime() - end > 0) throw new SocketTimeoutException("request deadline"); }
        @Override public int read() throws IOException { check(); return super.read(); }
        @Override public int read(byte[] b, int off, int len) throws IOException { check(); return super.read(b, off, len); }
    }

    private final ServerSocket listener;
    private final Handler handler;
    private final Semaphore running;
    private final ThreadPoolExecutor connections;
    private final Set<Socket> open = ConcurrentHashMap.newKeySet();
    private volatile boolean closed;

    BridgeServer(int port, int concurrency, Handler handler) throws IOException {
        this.handler = handler;
        running = new Semaphore(concurrency, true);
        listener = new ServerSocket();
        try { listener.bind(new InetSocketAddress(InetAddress.getByAddress(new byte[] {127, 0, 0, 1}), port), 16); }
        catch (IOException e) { listener.close(); throw e; }
        connections = new ThreadPoolExecutor(0, MAX_CONNECTIONS, 30, TimeUnit.SECONDS, new SynchronousQueue<>(),
            task -> daemon(task, "traffic-bridge"), new ThreadPoolExecutor.AbortPolicy());
        daemon(this::accept, "traffic-bridge-accept").start();
    }

    int port() { return listener.getLocalPort(); }

    @Override public void close() {
        closed = true;
        quietly(listener);
        connections.shutdownNow();               // interrupts requests waiting for a handler slot
        open.forEach(BridgeServer::quietly);     // unblocks reads and writes in progress
    }

    static Response error(int status, String code) {
        return new Response(status, ("{\"error\":\"" + code + "\"}").getBytes(StandardCharsets.UTF_8));
    }

    private void accept() {
        while (!closed) {
            Socket client;
            try { client = listener.accept(); }
            catch (IOException e) {
                if (closed) return;
                try { Thread.sleep(50); } catch (InterruptedException interrupted) { return; }   // e.g. out of file descriptors
                continue;
            }
            open.add(client);
            try {
                if (closed) throw new RejectedExecutionException("closed");
                connections.execute(() -> serve(client));
            } catch (RejectedExecutionException full) {   // closing, or MAX_CONNECTIONS already open
                open.remove(client); quietly(client);
            }
        }
    }

    private void serve(Socket socket) {
        try (socket) {
            socket.setSoTimeout(REQUEST_TIMEOUT_MS);
            socket.setTcpNoDelay(true);
            InputStream raw = new BufferedInputStream(socket.getInputStream());
            OutputStream out = new BufferedOutputStream(socket.getOutputStream());
            Response response; long unread; boolean head = false;
            try {
                Parsed parsed = read(new Deadline(raw, System.nanoTime() + REQUEST_TIMEOUT_MS * 1_000_000L), out);
                if (parsed == null) return;   // connected and closed without sending a request
                head = parsed.request().method().equals("HEAD");
                unread = parsed.unread();
                response = run(parsed.request());
            } catch (Malformed e) {
                response = error(e.status, e.code); unread = DRAIN_BYTES;   // framing unknown: read until the client stops
            }
            write(out, response, !head);
            socket.shutdownOutput();
            if (unread > 0) drain(socket, raw, unread);
        } catch (IOException e) {
            // The client went away or was too slow, or the bridge is closing: nobody is left to answer.
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            open.remove(socket);
        }
    }

    private Response run(Request request) throws InterruptedException {
        if (!running.tryAcquire(REQUEST_TIMEOUT_MS, TimeUnit.MILLISECONDS)) return error(503, "BUSY");
        try { return handler.handle(request); }
        catch (RuntimeException e) { return error(500, "BRIDGE_ERROR"); }
        finally { running.release(); }
    }

    private static Parsed read(InputStream in, OutputStream out) throws IOException, Malformed {
        byte[] head = readHead(in);
        if (head == null) return null;
        String[] lines = new String(head, StandardCharsets.ISO_8859_1).split("\r\n", -1);
        String[] start = lines[0].split(" ", -1);
        if (start.length != 3 || !token(start[0]) || !(start[2].equals("HTTP/1.1") || start[2].equals("HTTP/1.0"))) throw malformed();
        // Origin-form only ("/path?query"): absolute and authority forms are proxy requests, never the adapter's.
        String target = start[1];
        if (!target.startsWith("/") || !visible(target) || target.indexOf('#') >= 0) throw malformed();
        Map<String, String> headers = new HashMap<>();
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i];
            int colon = line.indexOf(':');
            // Requiring a token before the colon also rejects obsolete line folding and stray CR or LF bytes.
            if (colon <= 0 || !token(line.substring(0, colon))) throw malformed();
            String name = line.substring(0, colon).toLowerCase(Locale.ROOT), value = trim(line.substring(colon + 1));
            if (!fieldValue(value)) throw malformed();
            if (headers.putIfAbsent(name, value) != null && SINGLETON_FIELDS.contains(name)) throw malformed();
        }
        if (headers.containsKey("transfer-encoding")) throw malformed();   // the adapter always sends Content-Length
        String declared = headers.get("content-length");
        if (declared != null && !declared.matches("[0-9]{1,15}")) throw malformed();
        long length = declared == null ? 0 : Long.parseLong(declared);
        byte[] body = null;
        if (length <= MAX_BODY_BYTES) {
            if (length > 0 && "100-continue".equalsIgnoreCase(headers.get("expect"))) {
                out.write("HTTP/1.1 100 Continue\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
                out.flush();
            }
            body = in.readNBytes((int) length);
            if (body.length != length) throw new EOFException("request body ended early");
        }
        int q = target.indexOf('?');
        Request request = new Request(start[0], q < 0 ? target : target.substring(0, q), q < 0 ? null : target.substring(q + 1),
            Collections.unmodifiableMap(headers), body);
        return new Parsed(request, body == null ? length : 0);
    }

    /** The request line and header fields without the final blank line; null at end of stream before any request. */
    private static byte[] readHead(InputStream in) throws IOException, Malformed {
        byte[] buf = new byte[MAX_HEADER_BYTES];
        int n = 0;
        while (true) {
            int b = in.read();
            if (b < 0) { if (n == 0) return null; throw new EOFException("request head ended early"); }
            if (n == 0 && (b == '\r' || b == '\n')) continue;   // RFC 9112 section 2.2: ignore empty lines before a request
            if (n == buf.length) throw new Malformed(431, "PAYLOAD_TOO_LARGE");
            buf[n++] = (byte) b;
            if (n >= 4 && buf[n - 4] == '\r' && buf[n - 3] == '\n' && buf[n - 2] == '\r' && buf[n - 1] == '\n') return Arrays.copyOf(buf, n - 4);
        }
    }

    private static void write(OutputStream out, Response response, boolean body) throws IOException {
        String head = "HTTP/1.1 " + response.status() + " " + reason(response.status()) + "\r\n"
            + "Content-Type: application/json\r\n"
            + "Cache-Control: no-store\r\n"
            + "X-Content-Type-Options: nosniff\r\n"
            + (response.status() == 405 ? "Allow: POST\r\n" : "")
            + "Content-Length: " + response.body().length + "\r\n"
            + "Connection: close\r\n\r\n";
        out.write(head.getBytes(StandardCharsets.ISO_8859_1));
        if (body) out.write(response.body());
        out.flush();
    }

    /** Discards what the client is still sending, so closing does not reset the connection before it reads the answer. */
    private static void drain(Socket socket, InputStream in, long limit) {
        try {
            socket.setSoTimeout(1000);
            long end = System.nanoTime() + 2_000_000_000L;
            byte[] buffer = new byte[8192];
            for (long left = Math.min(limit, DRAIN_BYTES); left > 0 && System.nanoTime() - end < 0; ) {
                int n = in.read(buffer, 0, (int) Math.min(buffer.length, left));
                if (n < 0) return;
                left -= n;
            }
        } catch (IOException ignored) {
            // Timed out or reset: close regardless.
        }
    }

    private static Malformed malformed() { return new Malformed(400, "INVALID_ARGUMENT"); }
    private static Thread daemon(Runnable task, String name) { Thread t = new Thread(task, name); t.setDaemon(true); return t; }
    private static void quietly(Closeable c) { try { c.close(); } catch (IOException ignored) {} }

    private static boolean token(String s) {
        if (s.isEmpty()) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || "!#$%&'*+-.^_`|~".indexOf(c) >= 0)) return false;
        }
        return true;
    }
    private static boolean visible(String s) {
        for (int i = 0; i < s.length(); i++) if (s.charAt(i) < 0x21 || s.charAt(i) > 0x7e) return false;
        return true;
    }
    private static boolean fieldValue(String s) {
        for (int i = 0; i < s.length(); i++) { char c = s.charAt(i); if (c < 0x20 && c != '\t' || c == 0x7f) return false; }
        return true;
    }
    private static String trim(String s) {
        int a = 0, b = s.length();
        while (a < b && (s.charAt(a) == ' ' || s.charAt(a) == '\t')) a++;
        while (b > a && (s.charAt(b - 1) == ' ' || s.charAt(b - 1) == '\t')) b--;
        return s.substring(a, b);
    }
    private static String reason(int status) {
        return switch (status) {
            case 200 -> "OK"; case 400 -> "Bad Request"; case 401 -> "Unauthorized"; case 403 -> "Forbidden";
            case 405 -> "Method Not Allowed"; case 413 -> "Content Too Large"; case 431 -> "Request Header Fields Too Large";
            case 500 -> "Internal Server Error"; case 503 -> "Service Unavailable"; default -> "Error";
        };
    }
}
