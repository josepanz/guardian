package io.github.josepanz.guardian.core.mode;

import java.util.logging.Level;
import java.util.logging.Logger;

/** Destino de los eventos de {@code SHADOW}. Debe ser seguro entre hilos y no lanzar. */
public interface GuardianEventLog {

  /**
   * Registra un evento.
   *
   * @param event evento (sin secretos)
   */
  void log(GuardianEvent event);

  /**
   * Log por defecto: {@code java.util.logging} en el logger {@code
   * io.github.josepanz.guardian.shadow}, una línea JSON por evento ({@code WARNING} si habría
   * rechazado, {@code INFO} si habría pasado).
   *
   * @return destino por defecto
   */
  static GuardianEventLog jul() {
    final Logger logger = Logger.getLogger("io.github.josepanz.guardian.shadow");
    return new GuardianEventLog() {
      @Override
      public void log(GuardianEvent event) {
        logger.log(event.denied() ? Level.WARNING : Level.INFO, event.toJson());
      }
    };
  }
}
