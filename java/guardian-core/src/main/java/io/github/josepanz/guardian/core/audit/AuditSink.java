package io.github.josepanz.guardian.core.audit;

/**
 * Destino de los eventos de auditoría (patrón strategy): el core solo emite; la cadena {@code
 * audit-chain} la implementa quien lo integra (el servidor, un logger, etc.).
 */
public interface AuditSink {

  /** Destino que descarta los eventos. Úselo solo en pruebas o herramientas sin auditoría. */
  AuditSink NOOP =
      new AuditSink() {
        @Override
        public void record(AuditEvent event) {
          // descarte explícito
        }
      };

  /**
   * Registra un evento.
   *
   * @param event evento, sin material de claves
   */
  void record(AuditEvent event);
}
