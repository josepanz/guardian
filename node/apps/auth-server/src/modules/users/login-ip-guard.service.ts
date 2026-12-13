// Bloqueo progresivo por IP (WORKPLAN §2.8), complementario al de cuenta. Patrón: contador con
// backoff exponencial — acumula fallos entre cuentas (un atacante que rota usuarios desde una IP
// igual se bloquea). La clave es el HMAC de la IP (nunca la IP). Sin fallos durante la ventana el
// contador se reinicia. El éxito NO lo reinicia (un atacante no puede "limpiarlo" iniciando
// sesión con una cuenta propia). Sin IP conocida no aplica.
import { Injectable } from "@nestjs/common";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { LoginPolicyService } from "../login-policy/login-policy.service";
import { OpaqueTokenService } from "../oauth/opaque-token.service";

@Injectable()
export class LoginIpGuard {
  constructor(
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly opaque: OpaqueTokenService,
    private readonly policy: LoginPolicyService,
  ) {}

  /** Segundos que faltan para que la IP pueda reintentar; `0` si no está bloqueada. */
  async retryAfterSeconds(ip: string | undefined): Promise<number> {
    if (ip === undefined) return 0;
    const now = this.clock.nowDate().getTime();
    const hashes = this.opaque.candidates("login-ip", ip).map((c) => c.hash);
    const rows = await this.prisma.loginIpLock.findMany({ where: { keyHash: { in: hashes } } });
    const until = Math.max(0, ...rows.map((r) => r.lockedUntil?.getTime() ?? 0));
    return until > now ? Math.ceil((until - now) / 1000) : 0;
  }

  async registerFailure(ip: string | undefined): Promise<void> {
    if (ip === undefined) return;
    // Base de datos (plataforma) sobre entorno, con caché corta.
    const { ipMaxFailedAttempts, ipLockoutSeconds, ipLockoutMaxSeconds, ipWindowSeconds } =
      await this.policy.effectiveIp();
    const now = this.clock.nowDate();
    const { hash: keyHash } = this.opaque.hashForStorage("login-ip", ip);
    const stale = new Date(now.getTime() - ipWindowSeconds * 1000);
    const existing = await this.prisma.loginIpLock.findFirst({ where: { keyHash } });
    if (existing === null) {
      try {
        await this.prisma.loginIpLock.create({
          data: { keyHash, failures: 1, lastFailureAt: now, lockedUntil: null },
        });
        return;
      } catch {
        // alta concurrente de la misma IP: se continúa como actualización
      }
    }
    const reset = await this.prisma.loginIpLock.updateMany({
      where: { keyHash, lastFailureAt: { lt: stale } },
      data: { failures: 1, lastFailureAt: now, lockedUntil: null },
    });
    if (reset.count === 1) return;
    await this.prisma.loginIpLock.update({
      where: { keyHash },
      data: { failures: { increment: 1 }, lastFailureAt: now },
    });
    const row = await this.prisma.loginIpLock.findFirst({ where: { keyHash } });
    const excess = (row?.failures ?? 0) - ipMaxFailedAttempts;
    if (excess >= 0) {
      const seconds = Math.min(ipLockoutSeconds * 2 ** Math.min(excess, 30), ipLockoutMaxSeconds);
      await this.prisma.loginIpLock.update({
        where: { keyHash },
        data: { lockedUntil: new Date(now.getTime() + seconds * 1000) },
      });
    }
  }
}
