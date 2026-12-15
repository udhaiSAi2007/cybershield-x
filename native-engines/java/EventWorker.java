import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.time.Instant;

/** Queue-worker contract: stdin event lines -> stdout acknowledgements. */
public final class EventWorker {
  public static void main(String[] args) throws Exception {
    try (BufferedReader reader = new BufferedReader(new InputStreamReader(System.in))) {
      String line;
      while ((line = reader.readLine()) != null) {
        if (line.length() > 1_000_000) {
          System.out.println("{\"error\":\"event_too_large\"}");
          continue;
        }
        System.out.println("{\"processed\":true,\"processed_at\":\"" + Instant.now() + "\",\"event\":" + quote(line) + "}");
      }
    }
  }

  private static String quote(String value) {
    return "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
  }
}
