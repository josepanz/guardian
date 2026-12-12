// CSRF y Origin para solicitudes autenticadas por cookie o por interacción (TOKENS §4).
// Patrón: fachada sobre el core — el doble envío firmado (`issueCsrfToken`/`verifyCsrfToken`) y
// `checkOrigin` viven en el core; acá solo se cablea con el KeyRing y se traduce a 403.
// El token va ligado al `sid` (o al id de interacción antes del login): no sirve entre sesiones.
import { HttpException, Inject, Injectable } from "@nestjs/common";
import {
  GuardianError,
  checkOrigin,
  issueCsrfToken,
  verifyCsrfToken,
} from "@josepanz/guardian-core";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { KeyRingService } from "../../core/crypto/key-ring.service";

/** 403 con código estable (`ORIGIN_DENIED`, `INVALID_CSRF`…) solo para logs; el cuerpo es genérico. */
export class CsrfError extends HttpException {
  constructor(readonly code: string) {
    super("Acceso denegado", 403);
    this.name = "CsrfError";
  }
}

export interface CsrfRequestContext {
  readonly csrfToken: string | undefined;
  readonly origin: string | undefined;
  readonly secFetchSite: string | undefined;
}

@Injectable()
export class CsrfService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly keys: KeyRingService,
  ) {}

  issue(sid: string): string {
    return issueCsrfToken(this.keys.ring, this.keys.ring.activeVersion(), sid);
  }

  /** Origen del issuer: las solicitudes del mismo sitio lo llevan en `Origin`. */
  issuerOrigin(): string {
    return new URL(this.config.issuer).origin;
  }

  /** Orígenes permitidos para las UIs propias: login-ui, admin-console (si hay) y el issuer. */
  interactionOrigins(): string[] {
    const { loginUiUrl, adminConsoleUrl } = this.config.oauth;
    return [
      ...new Set([
        new URL(loginUiUrl).origin,
        ...(adminConsoleUrl === undefined ? [] : [new URL(adminConsoleUrl).origin]),
        this.issuerOrigin(),
      ]),
    ];
  }

  /**
   * Solo `Origin`/`Sec-Fetch-Site` (formularios públicos sin sesión: registro, reset, verificación).
   * Sin sesión no hay token CSRF que ligar, pero el origen sigue siendo obligatorio.
   */
  assertOriginOnly(ctx: Omit<CsrfRequestContext, "csrfToken">): void {
    try {
      checkOrigin({
        origin: ctx.origin,
        allowedOrigins: this.interactionOrigins(),
        secFetchSite: ctx.secFetchSite,
      });
    } catch (e) {
      throw new CsrfError(e instanceof GuardianError ? e.code : "CSRF_ERROR");
    }
  }

  /** Exige `Origin`/`Sec-Fetch-Site` válidos y un token CSRF ligado a `sid`. */
  assertRequest(ctx: CsrfRequestContext, sid: string, allowedOrigins: readonly string[]): void {
    try {
      checkOrigin({
        origin: ctx.origin,
        allowedOrigins,
        secFetchSite: ctx.secFetchSite,
      });
      if (ctx.csrfToken === undefined || ctx.csrfToken === "")
        throw new GuardianError("CSRF_MISSING");
      const versions = this.keys.ring.versions();
      verifyCsrfToken(this.keys.ring, versions, ctx.csrfToken, sid);
    } catch (e) {
      throw new CsrfError(e instanceof GuardianError ? e.code : "CSRF_ERROR");
    }
  }
}
