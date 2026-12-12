package io.github.josepanz.guardian.core.pipeline;

/** Búsqueda de claves GRS-1 por {@code kid} (SPI del integrador). */
public interface Grs1KeyRegistry {

  /**
   * Busca una clave.
   *
   * @param kid kid del header de firma
   * @return la identidad o {@code null} si no existe
   */
  Grs1Identity find(String kid);
}
