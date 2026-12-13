// Rangos válidos de la política de login. Patrón: fuente única — los comparten el `env.schema`
// (variables de entorno) y la validación de la política guardada en base (API de administración),
// para que ambas fuentes acepten exactamente los mismos valores.
export interface Range {
  readonly min: number;
  readonly max: number;
}

export const LOGIN_LIMITS = {
  maxFailedAttempts: { min: 3, max: 50 },
  lockoutSeconds: { min: 5, max: 3600 },
  lockoutMaxSeconds: { min: 30, max: 86_400 },
  ipMaxFailedAttempts: { min: 3, max: 1000 },
  ipLockoutSeconds: { min: 5, max: 3600 },
  ipLockoutMaxSeconds: { min: 30, max: 86_400 },
} as const satisfies Record<string, Range>;

export type LoginLimitKey = keyof typeof LOGIN_LIMITS;
