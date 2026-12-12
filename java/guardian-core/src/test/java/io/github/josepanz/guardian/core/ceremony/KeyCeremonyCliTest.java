package io.github.josepanz.guardian.core.ceremony;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Ceremonia de claves: generate, split, combine y verify-kcv, con salida única y sin escribir a
 * disco por defecto.
 */
class KeyCeremonyCliTest {

  private static final class Run {
    private int code;
    private String out;
    private String err;
  }

  private static Run run(String stdin, String... args) {
    ByteArrayOutputStream o = new ByteArrayOutputStream();
    ByteArrayOutputStream e = new ByteArrayOutputStream();
    Run r = new Run();
    r.code =
        KeyCeremonyCli.run(
            args,
            new ByteArrayInputStream(stdin.getBytes(StandardCharsets.UTF_8)),
            new PrintStream(o, true),
            new PrintStream(e, true));
    r.out = new String(o.toByteArray(), StandardCharsets.UTF_8);
    r.err = new String(e.toByteArray(), StandardCharsets.UTF_8);
    return r;
  }

  private static String field(String out, String label) {
    for (String line : out.split("\n")) {
      if (line.startsWith(label + ": ")) {
        return line.substring(label.length() + 2).trim();
      }
    }
    throw new AssertionError("no hay línea " + label + " en: " + out);
  }

  @Test
  void generaUnaClaveConSuKcvYLaAudita() {
    Run r = run("", "generate", "--actor", "custodio-1");
    assertThat(r.code).isZero();
    String key = field(r.out, "key");
    assertThat(key).hasSize(64).matches("[0-9a-f]+");
    assertThat(field(r.out, "kcv")).hasSize(6);
    assertThat(r.err).contains("action=generate").contains("actor=custodio-1").doesNotContain(key);
  }

  @Test
  void splitShamirYCombineRecuperanElKcvSinMostrarLaClave() {
    Run split = run("", "split", "--mode", "shamir", "--threshold", "2", "--shares", "3");
    assertThat(split.code).isZero();
    String kcv = field(split.out, "root-kcv");
    List<String> shares = new ArrayList<String>();
    for (String line : split.out.split("\n")) {
      if (line.startsWith("share ")) {
        shares.add(line);
      }
    }
    assertThat(shares).hasSize(3);
    Run combine = run(shares.get(2) + "\n" + shares.get(0) + "\n", "combine", "--kcv", kcv);
    assertThat(combine.code).isZero();
    assertThat(field(combine.out, "kcv")).isEqualTo(kcv);
    assertThat(combine.out).doesNotContain("secret:");

    Run revealed = run(shares.get(1) + "\n" + shares.get(0) + "\n", "combine", "--print-secret");
    assertThat(field(revealed.out, "secret")).hasSize(64);

    Run insufficient = run(shares.get(0) + "\n", "combine");
    assertThat(insufficient.code).isEqualTo(1);
    assertThat(insufficient.err).contains("INSUFFICIENT_SHARES");
  }

  @Test
  void splitXorExigeTodosLosComponentes() {
    Run split = run("", "split", "--mode", "xor", "--shares", "3");
    String kcv = field(split.out, "root-kcv");
    List<String> parts = new ArrayList<String>();
    for (String line : split.out.split("\n")) {
      if (line.startsWith("component ")) {
        parts.add(line);
      }
    }
    assertThat(parts).hasSize(3);
    assertThat(run(String.join("\n", parts) + "\n", "combine", "--mode", "xor", "--kcv", kcv).code)
        .isZero();
    Run missing = run(parts.get(0) + "\n" + parts.get(1) + "\n", "combine", "--mode", "xor");
    assertThat(missing.code).isEqualTo(1);
    assertThat(missing.err).contains("INSUFFICIENT_COMPONENTS");
  }

  @Test
  void verifyKcvCompara() {
    Run gen = run("", "generate");
    String key = field(gen.out, "key");
    String kcv = field(gen.out, "kcv");
    assertThat(run(key + "\n", "verify-kcv", "--kcv", kcv).code).isZero();
    assertThat(run(key + "\n", "verify-kcv", "--kcv", "000000").code).isEqualTo(1);
  }

  @Test
  void soloEscribeADiscoConOutExplicito(@TempDir Path dir) throws IOException {
    Run noOut = run("", "split", "--threshold", "2", "--shares", "2");
    assertThat(noOut.code).isZero();
    assertThat(Files.list(dir).count()).isZero();

    Path target = dir.resolve("partes");
    Run withOut = run("", "split", "--threshold", "2", "--shares", "2", "--out", target.toString());
    assertThat(withOut.code).isZero();
    assertThat(withOut.out).doesNotContain("sss1.");
    assertThat(Files.list(target).count()).isEqualTo(2);
  }

  @Test
  void usoIncorrectoDevuelveCodigoDos() {
    assertThat(run("").code).isEqualTo(2);
    assertThat(run("", "nope").code).isEqualTo(2);
    assertThat(run("", "split", "--shares").code).isEqualTo(2);
  }
}
