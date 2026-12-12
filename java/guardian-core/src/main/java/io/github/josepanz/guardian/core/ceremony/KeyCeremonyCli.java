package io.github.josepanz.guardian.core.ceremony;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.audit.AuditEvent;
import io.github.josepanz.guardian.core.audit.AuditSink;
import io.github.josepanz.guardian.core.codec.Hex;
import io.github.josepanz.guardian.core.crypto.Bytes;
import io.github.josepanz.guardian.core.gkb.Gkb1;
import io.github.josepanz.guardian.core.sss.Share;
import io.github.josepanz.guardian.core.sss.Sss1;
import io.github.josepanz.guardian.core.sss.Xor1;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * CLI de la ceremonia de master key ({@code guardian-keyceremony}): {@code generate}, {@code
 * split}, {@code combine} y {@code verify-kcv}. Patrón: command dispatcher sobre {@link #run}, que
 * no llama a {@code System.exit} para poder probarse. Imprime los shares una sola vez y nunca
 * escribe a disco salvo con {@code --out} explícito; el secreto entra por stdin (no por argv) y
 * solo se imprime con {@code --print-secret}. Cada acción se audita en stderr. Códigos de salida: 0
 * éxito, 1 fallo de la operación, 2 uso incorrecto.
 */
public final class KeyCeremonyCli {

  private static final SecureRandom RANDOM = new SecureRandom();

  private KeyCeremonyCli() {}

  /**
   * Punto de entrada del jar.
   *
   * @param args argumentos
   */
  public static void main(String[] args) {
    System.exit(run(args, System.in, System.out, System.err));
  }

  /**
   * Ejecuta un comando.
   *
   * @param args argumentos (comando seguido de opciones)
   * @param in entrada estándar
   * @param out salida estándar
   * @param err salida de error y auditoría
   * @return código de salida
   */
  public static int run(String[] args, InputStream in, PrintStream out, PrintStream err) {
    if (args.length == 0 || "--help".equals(args[0]) || "-h".equals(args[0])) {
      usage(err);
      return args.length == 0 ? 2 : 0;
    }
    Map<String, String> opts = new HashMap<String, String>();
    for (int i = 1; i < args.length; i++) {
      if (!args[i].startsWith("--")) {
        err.println("argumento inesperado: " + args[i]);
        return 2;
      }
      String key = args[i].substring(2);
      boolean flag = "print-secret".equals(key) || "secret-stdin".equals(key);
      if (flag) {
        opts.put(key, "true");
      } else if (i + 1 < args.length) {
        opts.put(key, args[++i]);
      } else {
        err.println("falta el valor de --" + key);
        return 2;
      }
    }
    final String actor =
        opts.containsKey("actor") ? opts.get("actor") : System.getProperty("user.name", "unknown");
    final PrintStream audit = err;
    AuditSink sink =
        new AuditSink() {
          @Override
          public void record(AuditEvent e) {
            audit.println(
                "audit: action="
                    + e.action()
                    + " actor="
                    + actor
                    + " kcv="
                    + e.kcv()
                    + " reason="
                    + e.reason());
          }
        };
    try {
      BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
      switch (args[0]) {
        case "generate":
          return generate(opts, out, sink, actor);
        case "split":
          return split(opts, reader, out, sink, actor);
        case "combine":
          return combine(opts, reader, out, sink, actor);
        case "verify-kcv":
          return verifyKcv(opts, reader, out, sink, actor);
        default:
          err.println("comando desconocido: " + args[0]);
          usage(err);
          return 2;
      }
    } catch (GuardianException e) {
      err.println("error: " + e.getCode());
      sink.record(new AuditEvent("failed:" + args[0], actor, null, null, e.getCode()));
      return 1;
    } catch (IOException e) {
      err.println("error de E/S: " + e.getClass().getSimpleName());
      return 1;
    } catch (NumberFormatException e) {
      err.println("valor numérico inválido");
      return 2;
    }
  }

  private static int generate(Map<String, String> o, PrintStream out, AuditSink sink, String actor)
      throws IOException {
    int bytes = o.containsKey("bytes") ? Integer.parseInt(o.get("bytes")) : 32;
    if (bytes < 32 || bytes > 1024) {
      throw new GuardianException("INVALID_PARAMS", "--bytes entre 32 y 1024");
    }
    byte[] key = new byte[bytes];
    RANDOM.nextBytes(key);
    try {
      String kcv = Gkb1.kcv(key);
      sink.record(new AuditEvent("generate", actor, null, kcv, "ceremony"));
      out.println("kcv: " + kcv);
      emitSecret("key", Hex.encode(key), o.get("out"), out);
      return 0;
    } finally {
      Bytes.wipe(key);
    }
  }

  private static int split(
      Map<String, String> o, BufferedReader in, PrintStream out, AuditSink sink, String actor)
      throws IOException {
    String mode = o.containsKey("mode") ? o.get("mode") : "shamir";
    int n = Integer.parseInt(require(o, "shares"));
    byte[] secret;
    if (o.containsKey("secret-stdin")) {
      secret = Hex.decode(readLine(in).trim());
    } else {
      secret = new byte[32];
      RANDOM.nextBytes(secret);
    }
    List<String> lines = new ArrayList<String>();
    try {
      String kcv = Gkb1.kcv(secret);
      if ("shamir".equals(mode)) {
        int k = Integer.parseInt(require(o, "threshold"));
        for (Share s : Sss1.split(secret, k, n)) {
          lines.add("share " + s.index() + "/" + n + ": " + s.encode());
          s.wipe();
        }
      } else if ("xor".equals(mode)) {
        for (Xor1.Component c : Xor1.split(secret, n)) {
          lines.add("component " + c.index() + "/" + n + ": " + c.encoded() + " kcv=" + c.kcv());
        }
      } else {
        throw new GuardianException("INVALID_PARAMS", "--mode debe ser shamir o xor");
      }
      sink.record(new AuditEvent("split:" + mode, actor, null, kcv, n + " partes"));
      out.println("root-kcv: " + kcv);
      String dir = o.get("out");
      if (dir == null) {
        for (String l : lines) {
          out.println(l);
        }
      } else {
        Path base = Paths.get(dir);
        Files.createDirectories(base);
        for (int i = 0; i < lines.size(); i++) {
          Files.write(
              base.resolve("part-" + (i + 1) + ".txt"),
              (lines.get(i) + "\n").getBytes(StandardCharsets.UTF_8));
        }
        out.println(lines.size() + " partes escritas en " + base);
      }
      return 0;
    } finally {
      Bytes.wipe(secret);
    }
  }

  private static int combine(
      Map<String, String> o, BufferedReader in, PrintStream out, AuditSink sink, String actor)
      throws IOException {
    String mode = o.containsKey("mode") ? o.get("mode") : "shamir";
    List<String> parts = new ArrayList<String>();
    for (String line = in.readLine(); line != null; line = in.readLine()) {
      String t = line.trim();
      int colon = t.lastIndexOf(": ");
      if (colon >= 0) {
        t = t.substring(colon + 2).trim();
      }
      int space = t.indexOf(' ');
      if (space > 0) {
        t = t.substring(0, space);
      }
      if (!t.isEmpty()) {
        parts.add(t);
      }
    }
    String expected = o.get("kcv");
    byte[] secret = "xor".equals(mode) ? Xor1.combine(parts, expected) : Sss1.combine(parts);
    try {
      String kcv = Gkb1.kcv(secret);
      if (expected != null && !expected.equals(kcv)) {
        throw new GuardianException("KCV_MISMATCH");
      }
      sink.record(new AuditEvent("combine:" + mode, actor, null, kcv, "ceremony"));
      out.println("kcv: " + kcv);
      if (o.containsKey("print-secret")) {
        emitSecret("secret", Hex.encode(secret), o.get("out"), out);
      }
      return 0;
    } finally {
      Bytes.wipe(secret);
    }
  }

  private static int verifyKcv(
      Map<String, String> o, BufferedReader in, PrintStream out, AuditSink sink, String actor)
      throws IOException {
    String expected = require(o, "kcv");
    byte[] key = Hex.decode(readLine(in).trim());
    try {
      String kcv = Gkb1.kcv(key);
      boolean ok = expected.equals(kcv);
      sink.record(new AuditEvent("verify-kcv", actor, null, kcv, ok ? "match" : "mismatch"));
      out.println(ok ? "kcv coincide: " + kcv : "kcv NO coincide");
      return ok ? 0 : 1;
    } finally {
      Bytes.wipe(key);
    }
  }

  private static void emitSecret(String label, String value, String file, PrintStream out)
      throws IOException {
    if (file == null) {
      out.println(label + ": " + value);
    } else {
      Files.write(Paths.get(file), (value + "\n").getBytes(StandardCharsets.UTF_8));
      out.println(label + " escrito en " + file);
    }
  }

  private static String require(Map<String, String> o, String key) {
    String v = o.get(key);
    if (v == null) {
      throw new GuardianException("INVALID_PARAMS", "falta --" + key);
    }
    return v;
  }

  private static String readLine(BufferedReader in) throws IOException {
    String line = in.readLine();
    if (line == null) {
      throw new GuardianException("INVALID_PARAMS", "falta el secreto en stdin");
    }
    return line;
  }

  private static void usage(PrintStream err) {
    err.println("uso: guardian-keyceremony <comando> [opciones]");
    err.println("  generate   [--bytes N] [--out ARCHIVO]");
    err.println(
        "  split      --shares N [--mode shamir|xor] [--threshold K] [--secret-stdin] [--out DIR]");
    err.println(
        "  combine    [--mode shamir|xor] [--kcv ESPERADO] [--print-secret] [--out ARCHIVO]  (partes por stdin)");
    err.println("  verify-kcv --kcv ESPERADO   (clave en hex por stdin)");
    err.println("  opción común: --actor NOMBRE");
  }
}
