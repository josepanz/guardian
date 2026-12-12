package io.github.josepanz.guardian.core.gkb;

import io.github.josepanz.guardian.core.GuardianException;
import io.github.josepanz.guardian.core.audit.AuditEvent;
import io.github.josepanz.guardian.core.audit.AuditSink;
import io.github.josepanz.guardian.core.crypto.Bytes;

/**
 * Clave desenvuelta con su header. Es el único componente que entrega el material: {@link
 * #authorize} hace cumplir el header y audita cada rechazo. {@code toString} enmascara; {@link
 * #close()} borra la clave.
 */
public final class UnwrappedKey implements AutoCloseable {

  private final KeyHeader header;
  private final byte[] key;
  private final String kcv;
  private final AuditSink sink;
  private final String actor;

  UnwrappedKey(KeyHeader header, byte[] key, String kcv, AuditSink sink, String actor) {
    this.header = header;
    this.key = key;
    this.kcv = kcv;
    this.sink = sink;
    this.actor = actor;
  }

  /**
   * Header autenticado.
   *
   * @return header
   */
  public KeyHeader header() {
    return header;
  }

  /**
   * KCV de la clave (6 hex), seguro de mostrar.
   *
   * @return kcv
   */
  public String kcv() {
    return kcv;
  }

  /**
   * Hace cumplir el header y entrega una copia de la clave. Cada rechazo se audita y lanza.
   *
   * @param operation operación que se quiere hacer
   * @param now instante actual en segundos Unix
   * @param destinationTrusted si el destino de un {@code export} es de confianza
   * @return copia del material (el llamador debe borrarla)
   * @throws GuardianException {@code EXPIRED}, {@code EXPORT_DENIED}, {@code USAGE_VIOLATION} o
   *     {@code MODE_VIOLATION}
   */
  public byte[] authorize(KeyOperation operation, long now, boolean destinationTrusted) {
    try {
      Gkb1.checkUse(header, operation, now, destinationTrusted);
    } catch (GuardianException e) {
      sink.record(
          new AuditEvent("use-denied:" + operation.wire(), actor, header.kid(), kcv, e.getCode()));
      throw e;
    }
    if (operation == KeyOperation.EXPORT) {
      sink.record(new AuditEvent("export", actor, header.kid(), kcv, "allowed"));
    }
    return key.clone();
  }

  /** Borra el material en memoria (best-effort). */
  @Override
  public void close() {
    Bytes.wipe(key);
  }

  @Override
  public String toString() {
    return "UnwrappedKey[kid=" + header.kid() + ", kcv=" + kcv + ", key=***]";
  }
}
