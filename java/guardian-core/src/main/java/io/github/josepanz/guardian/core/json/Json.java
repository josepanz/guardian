package io.github.josepanz.guardian.core.json;

import io.github.josepanz.guardian.core.GuardianException;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Parser JSON estricto y mínimo (uso interno de GCT-1 y de la verificación de JWT). Existe porque
 * las specs exigen rechazar claves duplicadas, algo que los parsers habituales aceptan en silencio,
 * y para no sumar dependencias. Enteros sin fracción ni exponente salen como {@link Long} (o {@link
 * BigInteger}); el resto numérico, como {@link Double}. Cualquier error lanza {@code BAD_JSON}.
 */
public final class Json {

  private static final int MAX_DEPTH = 32;

  private final String src;
  private int pos;

  private Json(String src) {
    this.src = src;
  }

  /**
   * Parsea un documento completo (sin texto sobrante).
   *
   * @param text JSON
   * @return {@code Map}, {@code List}, {@code String}, {@code Long}, {@code BigInteger}, {@code
   *     Double}, {@code Boolean} o {@code null}
   * @throws GuardianException {@code BAD_JSON} si es inválido o repite claves
   */
  public static Object parse(String text) {
    Json p = new Json(text);
    p.skipWs();
    Object v = p.value(0);
    p.skipWs();
    if (p.pos != text.length()) {
      throw p.fail();
    }
    return v;
  }

  /**
   * Parsea un objeto JSON.
   *
   * @param text JSON cuyo valor raíz es un objeto
   * @return mapa ordenado por aparición
   */
  @SuppressWarnings("unchecked")
  public static Map<String, Object> parseObject(String text) {
    Object v = parse(text);
    if (!(v instanceof Map)) {
      throw new GuardianException("BAD_JSON", "se esperaba un objeto");
    }
    return (Map<String, Object>) v;
  }

  /**
   * Escapa una cadena como literal JSON sin escapar los caracteres no ASCII (comillas incluidas).
   *
   * @param s texto
   * @return literal JSON
   */
  public static String quote(String s) {
    StringBuilder sb = new StringBuilder(s.length() + 2).append('"');
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      switch (c) {
        case '"':
          sb.append("\\\"");
          break;
        case '\\':
          sb.append("\\\\");
          break;
        case '\n':
          sb.append("\\n");
          break;
        case '\r':
          sb.append("\\r");
          break;
        case '\t':
          sb.append("\\t");
          break;
        case '\b':
          sb.append("\\b");
          break;
        case '\f':
          sb.append("\\f");
          break;
        default:
          if (c < 0x20) {
            sb.append(String.format("\\u%04x", (int) c));
          } else {
            sb.append(c);
          }
      }
    }
    return sb.append('"').toString();
  }

  private GuardianException fail() {
    return new GuardianException("BAD_JSON");
  }

  private void skipWs() {
    while (pos < src.length()) {
      char c = src.charAt(pos);
      if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
        pos++;
      } else {
        break;
      }
    }
  }

  private Object value(int depth) {
    if (depth > MAX_DEPTH || pos >= src.length()) {
      throw fail();
    }
    char c = src.charAt(pos);
    switch (c) {
      case '{':
        return object(depth);
      case '[':
        return array(depth);
      case '"':
        return string();
      case 't':
        return literal("true", Boolean.TRUE);
      case 'f':
        return literal("false", Boolean.FALSE);
      case 'n':
        return literal("null", null);
      default:
        return number();
    }
  }

  private Object literal(String word, Object value) {
    if (!src.startsWith(word, pos)) {
      throw fail();
    }
    pos += word.length();
    return value;
  }

  private Map<String, Object> object(int depth) {
    Map<String, Object> out = new LinkedHashMap<String, Object>();
    pos++;
    skipWs();
    if (peek() == '}') {
      pos++;
      return out;
    }
    while (true) {
      skipWs();
      if (peek() != '"') {
        throw fail();
      }
      String key = string();
      skipWs();
      if (peek() != ':') {
        throw fail();
      }
      pos++;
      skipWs();
      Object v = value(depth + 1);
      if (out.containsKey(key)) {
        throw new GuardianException("BAD_JSON", "clave duplicada");
      }
      out.put(key, v);
      skipWs();
      char c = peek();
      pos++;
      if (c == '}') {
        return out;
      }
      if (c != ',') {
        throw fail();
      }
    }
  }

  private List<Object> array(int depth) {
    List<Object> out = new ArrayList<Object>();
    pos++;
    skipWs();
    if (peek() == ']') {
      pos++;
      return out;
    }
    while (true) {
      skipWs();
      out.add(value(depth + 1));
      skipWs();
      char c = peek();
      pos++;
      if (c == ']') {
        return out;
      }
      if (c != ',') {
        throw fail();
      }
    }
  }

  private char peek() {
    if (pos >= src.length()) {
      throw fail();
    }
    return src.charAt(pos);
  }

  private String string() {
    pos++;
    StringBuilder sb = new StringBuilder();
    while (true) {
      char c = peek();
      pos++;
      if (c == '"') {
        return sb.toString();
      }
      if (c < 0x20) {
        throw fail();
      }
      if (c != '\\') {
        sb.append(c);
        continue;
      }
      char e = peek();
      pos++;
      switch (e) {
        case '"':
        case '\\':
        case '/':
          sb.append(e);
          break;
        case 'b':
          sb.append('\b');
          break;
        case 'f':
          sb.append('\f');
          break;
        case 'n':
          sb.append('\n');
          break;
        case 'r':
          sb.append('\r');
          break;
        case 't':
          sb.append('\t');
          break;
        case 'u':
          if (pos + 4 > src.length()) {
            throw fail();
          }
          try {
            sb.append((char) Integer.parseInt(src.substring(pos, pos + 4), 16));
          } catch (NumberFormatException ex) {
            throw fail();
          }
          pos += 4;
          break;
        default:
          throw fail();
      }
    }
  }

  private Object number() {
    int start = pos;
    if (peek() == '-') {
      pos++;
    }
    int digits = pos;
    if (peek() == '0') {
      pos++;
    } else {
      while (pos < src.length() && Character.isDigit(src.charAt(pos)) && src.charAt(pos) < 128) {
        pos++;
      }
    }
    if (pos == digits) {
      throw fail();
    }
    boolean integral = true;
    if (pos < src.length() && src.charAt(pos) == '.') {
      integral = false;
      pos++;
      int f = pos;
      while (pos < src.length() && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') {
        pos++;
      }
      if (pos == f) {
        throw fail();
      }
    }
    if (pos < src.length() && (src.charAt(pos) == 'e' || src.charAt(pos) == 'E')) {
      integral = false;
      pos++;
      if (pos < src.length() && (src.charAt(pos) == '+' || src.charAt(pos) == '-')) {
        pos++;
      }
      int f = pos;
      while (pos < src.length() && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') {
        pos++;
      }
      if (pos == f) {
        throw fail();
      }
    }
    String text = src.substring(start, pos);
    if (!integral) {
      return Double.valueOf(text);
    }
    BigInteger big = new BigInteger(text);
    return big.bitLength() < 64 ? (Object) Long.valueOf(big.longValue()) : big;
  }
}
