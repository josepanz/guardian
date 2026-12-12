package io.github.josepanz.guardian.core.grs;

import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.function.LongSupplier;

/** Store en memoria por proceso (solo desarrollo y pruebas): no se comparte entre instancias. */
public final class MemoryNonceStore implements NonceStore {

  private final Map<String, Long> expiry = new HashMap<String, Long>();
  private final LongSupplier clock;

  /** Crea el store con el reloj del sistema (segundos Unix). */
  public MemoryNonceStore() {
    this(
        new LongSupplier() {
          @Override
          public long getAsLong() {
            return System.currentTimeMillis() / 1000L;
          }
        });
  }

  /**
   * Crea el store con un reloj inyectado.
   *
   * @param clock segundos Unix
   */
  public MemoryNonceStore(LongSupplier clock) {
    this.clock = clock;
  }

  @Override
  public synchronized boolean putIfAbsent(String key, long ttlSeconds) {
    long now = clock.getAsLong();
    for (Iterator<Map.Entry<String, Long>> it = expiry.entrySet().iterator(); it.hasNext(); ) {
      if (it.next().getValue() <= now) {
        it.remove();
      }
    }
    if (expiry.containsKey(key)) {
      return false;
    }
    expiry.put(key, now + ttlSeconds);
    return true;
  }
}
