package io.github.josepanz.guardian.client.testing;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;

/** Reloj controlable: los tests no duermen, avanzan el tiempo. */
public final class MutableClock extends Clock {

  private long millis;

  public MutableClock(long startMillis) {
    this.millis = startMillis;
  }

  public void advanceSeconds(long s) {
    millis += s * 1000L;
  }

  @Override
  public ZoneId getZone() {
    return ZoneOffset.UTC;
  }

  @Override
  public Clock withZone(ZoneId zone) {
    return this;
  }

  @Override
  public long millis() {
    return millis;
  }

  @Override
  public Instant instant() {
    return Instant.ofEpochMilli(millis);
  }
}
