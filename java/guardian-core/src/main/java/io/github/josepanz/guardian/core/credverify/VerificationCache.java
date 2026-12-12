package io.github.josepanz.guardian.core.credverify;

import java.time.Clock;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Caché LRU de verificaciones positivas con TTL por entrada y etiquetas (índice secundario) para
 * invalidar por {@code client_id} o {@code kid} (CREDENTIAL-VERIFY §6). Sin stale-if-error: lo
 * vencido se descarta y nunca se sirve. La primera etiqueta de cada entrada es la "primaria" (el
 * {@code client_id}) y se acota a {@code maxPerPrimaryTag} entradas. Sincronizada; sin I/O.
 *
 * @param <V> tipo de valor
 */
public final class VerificationCache<V> implements Invalidatable {

  private static final class Slot<V> {
    private final V value;
    private final long expiresAt;
    private final List<String> tags;

    Slot(V value, long expiresAt, List<String> tags) {
      this.value = value;
      this.expiresAt = expiresAt;
      this.tags = tags;
    }
  }

  private final int maxEntries;
  private final int maxPerPrimaryTag;
  private final Clock clock;
  private final Map<String, Slot<V>> map = new LinkedHashMap<String, Slot<V>>(16, 0.75f, true);
  private final Map<String, Set<String>> byTag = new HashMap<String, Set<String>>();

  /**
   * Crea la caché.
   *
   * @param maxEntries tope total de entradas
   * @param maxPerPrimaryTag tope por etiqueta primaria
   * @param clock reloj
   */
  public VerificationCache(int maxEntries, int maxPerPrimaryTag, Clock clock) {
    this.maxEntries = maxEntries;
    this.maxPerPrimaryTag = maxPerPrimaryTag;
    this.clock = clock;
  }

  /**
   * Obtiene una entrada vigente.
   *
   * @param key clave
   * @return valor o {@code null} si no existe o venció
   */
  public synchronized V get(String key) {
    Slot<V> s = map.get(key);
    if (s == null) {
      return null;
    }
    if (clock.millis() >= s.expiresAt) {
      drop(key);
      return null;
    }
    return s.value;
  }

  /**
   * Guarda una entrada.
   *
   * @param key clave
   * @param value valor
   * @param tags etiquetas (la primera es la primaria)
   * @param ttlMillis vida; si es 0 o menos no se guarda
   */
  public synchronized void put(String key, V value, List<String> tags, long ttlMillis) {
    drop(key);
    if (ttlMillis <= 0) {
      return;
    }
    map.put(key, new Slot<V>(value, clock.millis() + ttlMillis, new ArrayList<String>(tags)));
    for (int i = 0; i < tags.size(); i++) {
      Set<String> keys = byTag.get(tags.get(i));
      if (keys == null) {
        keys = new LinkedHashSet<String>();
        byTag.put(tags.get(i), keys);
      }
      keys.add(key);
      if (i == 0 && keys.size() > maxPerPrimaryTag) {
        drop(keys.iterator().next());
      }
    }
    if (map.size() > maxEntries) {
      Iterator<String> it = map.keySet().iterator();
      drop(it.next());
    }
  }

  @Override
  public synchronized void invalidate(String tag) {
    Set<String> keys = byTag.get(tag);
    if (keys != null) {
      for (String k : new ArrayList<String>(keys)) {
        drop(k);
      }
    }
    byTag.remove(tag);
  }

  /**
   * Cantidad de entradas.
   *
   * @return tamaño actual
   */
  public synchronized int size() {
    return map.size();
  }

  private void drop(String key) {
    Slot<V> s = map.remove(key);
    if (s == null) {
      return;
    }
    for (String t : s.tags) {
      Set<String> keys = byTag.get(t);
      if (keys != null) {
        keys.remove(key);
        if (keys.isEmpty()) {
          byTag.remove(t);
        }
      }
    }
  }
}
