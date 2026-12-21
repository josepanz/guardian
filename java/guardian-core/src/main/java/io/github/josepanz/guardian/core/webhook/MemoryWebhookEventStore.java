package io.github.josepanz.guardian.core.webhook;

import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.function.LongSupplier;

/**
 * Store en memoria por proceso (desarrollo, pruebas y un solo nodo): no se comparte entre réplicas.
 */
public final class MemoryWebhookEventStore implements WebhookEventStore {

  private final Map<String, Long> expiry = new HashMap<String, Long>();
  private final LongSupplier clock;

  /** Crea el store con el reloj del sistema (segundos Unix). */
  public MemoryWebhookEventStore() {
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
  public MemoryWebhookEventStore(LongSupplier clock) {
    this.clock = clock;
  }

  @Override
  public synchronized boolean claim(String eventId, long ttlSeconds) {
    long now = clock.getAsLong();
    for (Iterator<Map.Entry<String, Long>> it = expiry.entrySet().iterator(); it.hasNext(); ) {
      if (it.next().getValue() <= now) {
        it.remove();
      }
    }
    if (expiry.containsKey(eventId)) {
      return false;
    }
    expiry.put(eventId, now + ttlSeconds);
    return true;
  }

  @Override
  public synchronized void release(String eventId) {
    expiry.remove(eventId);
  }
}
