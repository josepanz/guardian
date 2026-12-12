package io.github.josepanz.guardian.core.sss;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.codec.B64u;
import io.github.josepanz.guardian.core.crypto.Bytes;
import io.github.josepanz.guardian.core.gkb.Gkb1;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Componentes XOR de SSS-1 ({@code ROOT = C1 ^ ... ^ Cn}): hacen falta los {@code n}. Los primeros
 * {@code n-1} salen de {@code SecureRandom}; la variante con componentes inyectados es solo para
 * vectores.
 */
public final class Xor1 {

  private static final SecureRandom RANDOM = new SecureRandom();

  private Xor1() {}

  /** Componente serializado y su KCV. */
  public static final class Component {
    private final int index;
    private final String encoded;
    private final String kcv;

    Component(int index, String encoded, String kcv) {
      this.index = index;
      this.encoded = encoded;
      this.kcv = kcv;
    }

    /**
     * Índice 1..n.
     *
     * @return índice
     */
    public int index() {
      return index;
    }

    /**
     * Texto {@code xor1.<b64u>}. Para imprimir una sola vez al custodio.
     *
     * @return representación textual
     */
    public String encoded() {
      return encoded;
    }

    /**
     * KCV del componente (se muestra al custodio por separado).
     *
     * @return 6 caracteres hex
     */
    public String kcv() {
      return kcv;
    }

    @Override
    public String toString() {
      return "Component[index=" + index + ", kcv=" + kcv + ", value=***]";
    }
  }

  /**
   * Divide la ROOT en {@code n} componentes.
   *
   * @param root secreto de 16 a 1024 bytes
   * @param n cantidad de componentes, de 2 a 255
   * @return componentes con índices 1..n
   */
  public static List<Component> split(byte[] root, int n) {
    if (n < 2 || n > 255 || root.length < 16 || root.length > 1024) {
      throw new GuardianException("INVALID_PARAMS");
    }
    List<byte[]> random = new ArrayList<byte[]>();
    for (int i = 0; i < n - 1; i++) {
      byte[] c = new byte[root.length];
      RANDOM.nextBytes(c);
      random.add(c);
    }
    try {
      return split(root, n, random);
    } finally {
      for (byte[] c : random) {
        Bytes.wipe(c);
      }
    }
  }

  /** Variante con componentes inyectados: solo para vectores de prueba. */
  static List<Component> split(byte[] root, int n, List<byte[]> random) {
    if (n < 2 || n > 255 || root.length < 16 || root.length > 1024 || random.size() != n - 1) {
      throw new GuardianException("INVALID_PARAMS");
    }
    byte[] last = root.clone();
    List<Component> out = new ArrayList<Component>();
    for (int i = 0; i < n - 1; i++) {
      byte[] c = random.get(i);
      if (c.length != root.length) {
        throw new GuardianException("INVALID_PARAMS");
      }
      for (int j = 0; j < last.length; j++) {
        last[j] ^= c[j];
      }
      out.add(component(i + 1, n, c));
    }
    out.add(component(n, n, last));
    Bytes.wipe(last);
    return out;
  }

  /**
   * Recombina los {@code n} componentes.
   *
   * @param components textos {@code xor1.<b64u>}
   * @param expectedRootKcv KCV esperado de la ROOT, o {@code null} si no se verifica
   * @return ROOT (el llamador debe borrarla)
   * @throws GuardianException {@code INVALID_COMPONENT}, {@code SET_MISMATCH}, {@code
   *     DUPLICATE_INDEX}, {@code INSUFFICIENT_COMPONENTS} o {@code KCV_MISMATCH}
   */
  public static byte[] combine(List<String> components, String expectedRootKcv) {
    int n = -1;
    int len = -1;
    List<Integer> indexes = new ArrayList<Integer>();
    List<byte[]> values = new ArrayList<byte[]>();
    for (String text : components) {
      byte[] bin = decode(text);
      int cn = bin[1] & 0xFF;
      int idx = bin[2] & 0xFF;
      byte[] value = Arrays.copyOfRange(bin, 3, bin.length);
      if (n >= 0 && (cn != n || value.length != len)) {
        throw new GuardianException("SET_MISMATCH");
      }
      n = cn;
      len = value.length;
      indexes.add(idx);
      values.add(value);
    }
    for (int i = 0; i < indexes.size(); i++) {
      for (int j = i + 1; j < indexes.size(); j++) {
        if (indexes.get(i).equals(indexes.get(j))) {
          throw new GuardianException("DUPLICATE_INDEX");
        }
      }
    }
    if (n < 0 || values.size() != n) {
      throw new GuardianException("INSUFFICIENT_COMPONENTS");
    }
    byte[] root = new byte[len];
    for (byte[] v : values) {
      for (int j = 0; j < len; j++) {
        root[j] ^= v[j];
      }
      Bytes.wipe(v);
    }
    if (expectedRootKcv != null && !expectedRootKcv.equals(Gkb1.kcv(root))) {
      Bytes.wipe(root);
      throw new GuardianException("KCV_MISMATCH");
    }
    return root;
  }

  private static Component component(int index, int n, byte[] value) {
    byte[] bin = new byte[3 + value.length];
    bin[0] = 1;
    bin[1] = (byte) n;
    bin[2] = (byte) index;
    System.arraycopy(value, 0, bin, 3, value.length);
    String encoded = "xor1." + B64u.encode(bin);
    Bytes.wipe(bin);
    return new Component(index, encoded, Gkb1.kcv(value));
  }

  private static byte[] decode(String text) {
    if (!text.startsWith("xor1.")) {
      throw new GuardianException("INVALID_COMPONENT");
    }
    byte[] bin;
    try {
      bin = B64u.decode(text.substring(5));
    } catch (GuardianException e) {
      throw new GuardianException("INVALID_COMPONENT");
    }
    int n = bin.length >= 3 ? bin[1] & 0xFF : 0;
    int idx = bin.length >= 3 ? bin[2] & 0xFF : 0;
    int len = bin.length - 3;
    if (bin.length < 3 || bin[0] != 1 || n < 2 || idx < 1 || idx > n || len < 16 || len > 1024) {
      throw new GuardianException("INVALID_COMPONENT");
    }
    return bin;
  }
}
