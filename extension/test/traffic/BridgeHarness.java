package traffic;

import com.google.gson.*;
import java.nio.file.*;
import java.util.*;

/** Synthetic integration harness. Exercises the real HTTP bridge without claiming live Burp coverage. */
public final class BridgeHarness {
    public static void main(String[] args) throws Exception {
        TrafficExtension ext = new TrafficExtension();
        ext.config = Path.of(args[0]);
        for (JsonElement item : JsonParser.parseString(Files.readString(Path.of(args[1]))).getAsJsonArray()) {
            JsonObject fixture = item.getAsJsonObject();
            TrafficExtension.Record r = new TrafficExtension.Record();
            r.meta = fixture.getAsJsonObject("metadata"); r.id = r.meta.get("id").getAsString();
            r.sourceId = r.meta.get("source_id").getAsInt(); r.revision = r.meta.get("revision").getAsInt();
            byte[] req = Base64.getDecoder().decode(fixture.get("request").getAsString());
            byte[] resp = fixture.get("response").isJsonNull() ? null : Base64.getDecoder().decode(fixture.get("response").getAsString());
            r.request = new TrafficExtension.Message(req, r.meta.getAsJsonObject("request"));
            r.response = new TrafficExtension.Message(resp, r.meta.getAsJsonObject("response"));
            r.weight = req.length + (resp == null ? 0 : resp.length) + r.meta.toString().length()*2L;
            ext.put(r);
        }
        ext.imported = true;
        ext.startBridge();
        System.out.println("READY");
        try { System.in.read(); } finally { ext.close(); }
    }
}
