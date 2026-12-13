// Registro de ids de advisory lock de PostgreSQL. Un id propio y documentado por mecanismo evita
// colisiones con otros usos de la misma base. Formato: bigint con el prefijo ASCII "GDN" (0x47444E)
// en los 3 bytes altos de un entero de 63 bits; los 5 bytes bajos numeran el mecanismo.
// Se usan SIEMPRE las variantes `pg_try_advisory_xact_lock` (o `pg_advisory_xact_lock` donde conviene
// esperar, como el seed) dentro de una transacción: el lock se libera al terminar (commit o rollback)
// y es seguro con pools de conexiones.

const NAMESPACE = 0x47444en << 40n;

export const ADVISORY_LOCKS = {
  /** Rotación de claves de firma: un solo pod rota a la vez. */
  SIGNING_KEY_ROTATION: NAMESPACE | 1n,
  /** Purga programada de filas vencidas: un solo pod purga a la vez. */
  EXPIRED_ROWS_PURGE: NAMESPACE | 2n,
  /** Anclaje de la cabeza de data_audit_log en audit_event: un solo pod ancla a la vez. */
  DATA_AUDIT_ANCHOR: NAMESPACE | 3n,
  /** CLI `guardian-seed`: varios Jobs a la vez se serializan (variante bloqueante `pg_advisory_xact_lock`). */
  SEED: NAMESPACE | 4n,
} as const;

export type AdvisoryLockName = keyof typeof ADVISORY_LOCKS;
