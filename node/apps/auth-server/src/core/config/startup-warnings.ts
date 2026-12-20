// Advertencias de arranque. Patrón: función pura sobre la configuración — los kill-switches y los
// fallbacks inseguros se permiten, pero NUNCA en silencio (regla de arquitectura 4 y 5).
import type { AppConfig } from "./app-config";

export function collectStartupWarnings(config: AppConfig): string[] {
  const warnings: string[] = [];
  for (const legacy of config.deprecatedEnvVars) {
    warnings.push(`${legacy} está deprecada: usar GUARDIAN_${legacy} (el fallback se retirará)`);
  }
  if (config.redisUrl === undefined) {
    warnings.push(
      "GUARDIAN_REDIS_URL ausente: rate limit en memoria por pod; sin estado compartido entre réplicas",
    );
  }
  if (config.masterKey.provider === "env") {
    warnings.push("MASTER_KEY_PROVIDER=env: solo apto para desarrollo; usar `file` o un KMS");
  }
  if (config.masterKey.provider === "db") {
    if (Object.keys(config.masterKey.kek.env).length > 0) {
      warnings.push(
        "GUARDIAN_KEK_V<n>: la KEK en variables de entorno es solo para desarrollo; usar GUARDIAN_KEK_FILES",
      );
    }
    if (config.masterKey.bootstrap) {
      warnings.push(
        "GUARDIAN_MASTER_KEY_BOOTSTRAP=true: crea la master key v1 si la base no tiene ninguna; apagar tras el primer arranque",
      );
    }
  }
  if (!config.signing.rotationEnabled) {
    warnings.push("SIGNING_ROTATION_ENABLED=false: la rotación automática de claves está apagada");
  }
  if (config.http.corsAllowedOrigins.length === 0) {
    warnings.push("CORS_ALLOWED_ORIGINS vacía: se rechazan todos los orígenes cruzados");
  }
  if (!config.isProduction && config.issuer.startsWith("http:")) {
    warnings.push("ISSUER_URL usa http: aceptable solo fuera de producción");
  }
  if (!config.sso.enabled) {
    warnings.push(
      "SSO_ENABLED=false: sin sesión de navegador; prompt=none siempre responde login_required",
    );
  }
  if (!config.purge.enabled) {
    warnings.push("PURGE_ENABLED=false: las filas vencidas no se purgan; usar un CronJob externo");
  }
  if (!config.webhooks.dispatchEnabled) {
    warnings.push(
      "WEBHOOKS_DISPATCH_ENABLED=false: este proceso no entrega eventos de negocio; otra réplica debe despacharlos",
    );
  }
  if (config.password.hibpEnabled) {
    warnings.push(
      "HIBP_ENABLED=true: se consulta un servicio externo (k-anonymity) al fijar contraseñas",
    );
  }
  if (config.password.expiryWarningDays > 0 && config.password.maxAgeDays === 0) {
    warnings.push(
      "PASSWORD_EXPIRY_WARNING_DAYS ignorada: sin PASSWORD_MAX_AGE_DAYS las contraseñas no vencen",
    );
  }
  return warnings;
}
