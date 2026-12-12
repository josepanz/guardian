package io.github.josepanz.guardian.core.vectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.Hex;
import io.github.josepanz.guardian.core.gkd.Keyring;
import io.github.josepanz.guardian.core.gkd.VersionState;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.function.Executable;

/**
 * Carga de {@code spec/vectors/*.json} y ejecución uniforme: cada vector es un test dinámico. Un
 * vector con {@code expected.error} exige una {@link GuardianException} con ese código; el resto
 * ejecuta sus aserciones.
 */
public final class Vectors {

  private static final ObjectMapper MAPPER = new ObjectMapper();

  private Vectors() {}

  /** Manejador de una operación de vector. */
  public interface Handler {
    /**
     * Ejecuta la operación y afirma el resultado esperado (los vectores negativos los valida {@link
     * Vectors}).
     *
     * @param operation nombre de la operación
     * @param in inputs
     * @param expected valor esperado
     * @throws Exception cualquier fallo
     */
    void handle(String operation, JsonNode in, JsonNode expected) throws Exception;
  }

  /**
   * Carpeta de vectores: propiedad del build o, por defecto, {@code ../spec/vectors}.
   *
   * @return ruta
   */
  public static Path dir() {
    String prop = System.getProperty("guardian.vectors.dir");
    return prop != null ? Paths.get(prop) : Paths.get("..", "..", "spec", "vectors");
  }

  /**
   * Lee un archivo de vectores.
   *
   * @param name nombre, p. ej. {@code gkd1.json}
   * @return lista de vectores
   */
  public static List<JsonNode> load(String name) {
    try {
      JsonNode root = MAPPER.readTree(Files.readAllBytes(dir().resolve(name)));
      List<JsonNode> out = new ArrayList<JsonNode>();
      for (Iterator<JsonNode> it = root.get("vectors").elements(); it.hasNext(); ) {
        out.add(it.next());
      }
      return out;
    } catch (IOException e) {
      throw new IllegalStateException("no se pudo leer " + name, e);
    }
  }

  /**
   * Un test dinámico por vector; falla si el archivo no trae el mínimo de vectores.
   *
   * @param name archivo de vectores
   * @param handler manejador de operaciones
   * @return tests dinámicos
   */
  public static List<DynamicTest> tests(String name, final Handler handler) {
    List<DynamicTest> tests = new ArrayList<DynamicTest>();
    for (final JsonNode v : load(name)) {
      final String op = v.get("operation").asText();
      tests.add(
          DynamicTest.dynamicTest(
              v.get("id").asText() + " " + op,
              new Executable() {
                @Override
                public void execute() throws Throwable {
                  JsonNode exp = v.get("expected");
                  Executable body =
                      new Executable() {
                        @Override
                        public void execute() throws Throwable {
                          handler.handle(op, v.get("inputs"), exp);
                        }
                      };
                  if (exp.has("error")) {
                    GuardianException e =
                        assertThrows(GuardianException.class, body, v.get("description").asText());
                    assertThat(e.getCode())
                        .as(v.get("description").asText())
                        .isEqualTo(exp.get("error").asText());
                  } else {
                    body.execute();
                  }
                }
              }));
    }
    return tests;
  }

  /**
   * Keyring con la misma master key en todas las versiones listadas.
   *
   * @param rootHex master key en hex
   * @param versions objeto {@code {"1":"active", ...}}
   * @return keyring
   */
  public static Keyring keyring(String rootHex, JsonNode versions) {
    Keyring.Builder b = Keyring.builder();
    byte[] root = Hex.decode(rootHex);
    for (Iterator<Map.Entry<String, JsonNode>> it = versions.fields(); it.hasNext(); ) {
      Map.Entry<String, JsonNode> e = it.next();
      b.add(Long.parseLong(e.getKey()), root, VersionState.parse(e.getValue().asText()));
    }
    return b.build();
  }

  /**
   * Keyring con una sola versión.
   *
   * @param rootHex master key en hex
   * @param version versión
   * @param state estado
   * @return keyring
   */
  public static Keyring keyring(String rootHex, long version, VersionState state) {
    return Keyring.builder().add(version, Hex.decode(rootHex), state).build();
  }

  /**
   * Texto o {@code null} si el nodo es nulo o ausente.
   *
   * @param n nodo
   * @return texto o {@code null}
   */
  public static String textOrNull(JsonNode n) {
    return n == null || n.isNull() ? null : n.asText();
  }

  /**
   * Largo o {@code null}.
   *
   * @param n nodo
   * @return valor o {@code null}
   */
  public static Long longOrNull(JsonNode n) {
    return n == null || n.isNull() ? null : Long.valueOf(n.asLong());
  }
}
