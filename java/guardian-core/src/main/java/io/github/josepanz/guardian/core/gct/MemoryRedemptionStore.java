package io.github.josepanz.guardian.core.gct;

import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/** Store en memoria por proceso: solo desarrollo y pruebas (no sirve entre instancias). */
public final class MemoryRedemptionStore implements RedemptionStore {

  private final Set<String> seen = Collections.synchronizedSet(new HashSet<String>());

  @Override
  public boolean redeem(String cid, long expiresAt) {
    return seen.add(cid);
  }
}
