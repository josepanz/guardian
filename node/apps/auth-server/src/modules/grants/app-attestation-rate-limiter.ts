// Límites propios del grant de atestación de app (desafío y canje), sobre el mismo almacén que el rate
// limit global (Redis compartido entre pods, o memoria). Tres frenos:
//  1. por IP: TODOS los intentos, por paso (desafío y canje por separado). Se cuenta primero;
//  2. tope duro por cliente (`APP_ATTESTATION_CLIENT_RATE_LIMIT`, 0 = apagado): todos los intentos;
//     lo comparten todas las instalaciones, así que cualquiera puede agotarlo — conviene dejarlo en 0;
//  3. freno por FALLOS del cliente (`APP_ATTESTATION_CLIENT_FAILURE_LIMIT`): solo cuentan los canjes
//     rechazados (desafío inválido, vencido o reusado; prueba mala en `enforce`). Agotado el cupo, NO
//     se corta a todos: se rechaza (429) solo a las IPs con fallos recientes para ese cliente (y a la
//     IP desconocida); una IP sin fallos sigue verificando, acotada por su cupo por IP. Así un atacante
//     con muchas IPs gasta un intento por IP y por ventana, y los dispositivos legítimos no se enteran.
import { Inject, Injectable } from "@nestjs/common";
import { RateLimitedException } from "../../common/http/problem.exceptions";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { GuardianThrottlerStorage } from "../../core/redis/redis-throttler.storage";

const WINDOW_MS = 60_000;
/** Contadores de fallos: sin bloqueo propio, solo se leen (el límite real lo aplica `guard`). */
const NO_LIMIT = Number.MAX_SAFE_INTEGER;
const FAIL_CLIENT = "attest-fail-client";
const FAIL_IP = "attest-fail-ip";

export type AttestationStep = "challenge" | "token";

@Injectable()
export class AppAttestationRateLimiter {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly storage: GuardianThrottlerStorage,
  ) {}

  private async count(name: string, key: string, limit: number): Promise<void> {
    const r = await this.storage.increment(`${name}:${key}`, WINDOW_MS, limit, WINDOW_MS, name);
    if (r.isBlocked) throw new RateLimitedException(r.timeToBlockExpire || r.timeToExpire);
  }

  private ipKey(clientRowId: string, ip: string | undefined): string {
    return `${clientRowId}:${ip ?? "unknown"}`;
  }

  ip(step: AttestationStep, ip: string | undefined): Promise<void> {
    const { ipRateLimit } = this.config.attestation;
    return this.count(`attest-${step}-ip`, ip ?? "unknown", ipRateLimit);
  }

  /** Tope duro de intentos por cliente; con `APP_ATTESTATION_CLIENT_RATE_LIMIT=0` no hace nada. */
  async client(step: AttestationStep, clientRowId: string): Promise<void> {
    const { clientRateLimit } = this.config.attestation;
    if (clientRateLimit === 0) return;
    await this.count(`attest-${step}-client`, clientRowId, clientRateLimit);
  }

  /**
   * Freno por fallos: si el cliente agotó su cupo de fallos en la ventana, rechaza a la IP que tuvo
   * fallos recientes para ese cliente (o que no se conoce). No cuenta nada.
   */
  async guard(clientRowId: string, ip: string | undefined): Promise<void> {
    const { clientFailureLimit } = this.config.attestation;
    const client = await this.storage.peek(`${FAIL_CLIENT}:${clientRowId}`, FAIL_CLIENT);
    if (client.totalHits < clientFailureLimit) return;
    if (ip === undefined) throw new RateLimitedException(Math.max(1, client.timeToExpire));
    const own = await this.storage.peek(`${FAIL_IP}:${this.ipKey(clientRowId, ip)}`, FAIL_IP);
    if (own.totalHits === 0) return;
    throw new RateLimitedException(Math.max(1, Math.min(client.timeToExpire, own.timeToExpire)));
  }

  /** Anota un canje rechazado del cliente desde la IP (suma al cupo de fallos y marca la IP). */
  async failure(clientRowId: string, ip: string | undefined): Promise<void> {
    await this.storage.increment(
      `${FAIL_CLIENT}:${clientRowId}`,
      WINDOW_MS,
      NO_LIMIT,
      0,
      FAIL_CLIENT,
    );
    await this.storage.increment(
      `${FAIL_IP}:${this.ipKey(clientRowId, ip)}`,
      WINDOW_MS,
      NO_LIMIT,
      0,
      FAIL_IP,
    );
  }
}
