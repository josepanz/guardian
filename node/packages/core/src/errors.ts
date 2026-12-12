// Patrón: error de dominio con código estable (spec/GKD-1 §2 "Errores").
// Por qué: los vectores exigen reportar el código; el mensaje es genérico y nunca incluye material secreto.

/** Error de guardian. `code` es parte del contrato (MAYUSCULAS_CON_GUION_BAJO). */
export class GuardianError extends Error {
  readonly code: string;

  constructor(code: string, options?: { cause?: unknown }) {
    super(code, options);
    this.name = "GuardianError";
    this.code = code;
  }
}

/** Funcionalidad declarada pero sin implementación (p. ej. el provider `pkcs11`). */
export class NotImplementedError extends GuardianError {
  constructor(what: string) {
    super("NOT_IMPLEMENTED");
    this.name = "NotImplementedError";
    this.detail = `${what} no está implementado todavía`;
  }

  readonly detail: string;
}

export function fail(code: string): never {
  throw new GuardianError(code);
}
