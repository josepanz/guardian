package io.github.josepanz.guardian.core.http;

import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Caché LRU acotada con vencimiento por entrada (uso interno de introspección y estado de
 * credenciales). Sincronizada: las operaciones son O(1) y no hacen I/O.
 *
 * @param <V> tipo de valor
 */
public final class TtlCache<V> {

  private static final class Entry<V> {
    private final V value;
    private final long expiresAt;

    Entry(V value, long expiresAt) {
      this.value = value;
      this.expiresAt = expiresAt;
    }
  }

  private final Map<String, Entry<V>> map;
  private final Clock clock;

  /**
   * Crea la caché.
   *
   * @param maxEntries tope de entradas; al excederlo se descarta la menos usada
   * @param clock reloj
   */
  public TtlCache(final int maxEntries, Clock clock) {
    this.clock = clock;
    this.map =
        new LinkedHashMap<String, Entry<V>>(16, 0.75f, true) {
          private static final long serialVersionUID = 1L;

          @Override
          protected boolean removeEldestEntry(Map.Entry<String, Entry<V>> eldest) {
            return size() > maxEntries;
          }
        };
  }

  /**
   * Obtiene una entrada vigente.
   *
   * @param key clave
   * @return la entrada o {@code null} si no existe o venció
   */
  public synchronized Hit<V> get(String key) {
    Entry<V> e = map.get(key);
    if (e == null) {
      return null;
    }
    if (clock.millis() >= e.expiresAt) {
      map.remove(key);
      return null;
    }
    return new Hit<V>(e.value);
  }

  /**
   * Guarda una entrada.
   *
   * @param key clave
   * @param value valor (puede ser {@code null}: caché negativa)
   * @param ttlMillis vida en milisegundos; si es 0 o menos no se guarda
   */
  public synchronized void put(String key, V value, long ttlMillis) {
    if (ttlMillis > 0) {
      map.put(key, new Entry<V>(value, clock.millis() + ttlMillis));
    }
  }

  /** Vacía la caché. */
  public synchronized void clear() {
    map.clear();
  }

  /**
   * Acierto de caché (permite distinguir "no está" de "está y vale null").
   *
   * @param <V> tipo de valor
   */
  public static final class Hit<V> {
    private final V value;

    Hit(V value) {
      this.value = value;
    }

    /**
     * Valor cacheado.
     *
     * @return valor, posiblemente {@code null}
     */
    public V value() {
      return value;
    }
  }
}
