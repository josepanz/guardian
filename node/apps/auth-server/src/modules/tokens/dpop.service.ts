// DPoP (RFC 9449) en el servidor. Patrón: adapter del `verifyDpopProof` del core + anti-replay
// de `jti` en la base (INSERT único). El `htu` se arma con el issuer configurado, no con el Host
// del request (detrás de un proxy el Host no es confiable). DPoP es opcional por cliente: si el
// cliente lo exige (`dpopRequired`) y no llega prueba, se rechaza con `invalid_dpop_proof`.
import { Inject, Injectable } from "@nestjs/common";
import { GuardianError, verifyDpopProof } from "@josepanz/guardian-core";
import { OAuthError } from "../../common/oauth/oauth-error";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { JtiService } from "../oauth/jti.service";

export interface DpopRequest {
  readonly method: string;
  /** Ruta absoluta del endpoint (`/oauth2/token`), sin query. */
  readonly path: string;
  readonly dpopHeader: string | readonly string[] | undefined;
  /** Access token presentado (userinfo): exige `ath`. */
  readonly accessToken?: string;
}

@Injectable()
export class DpopService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly clock: ClockService,
    private readonly jti: JtiService,
  ) {}

  /** Devuelve el thumbprint (`jkt`) de la prueba, o `undefined` si no hay cabecera DPoP. */
  async validate(req: DpopRequest): Promise<string | undefined> {
    if (req.dpopHeader === undefined) return undefined;
    if (typeof req.dpopHeader !== "string") {
      throw new OAuthError("invalid_dpop_proof", { reason: "DPOP_MULTIPLE_HEADERS" });
    }
    const window = this.config.oauth.dpopMaxAgeSeconds;
    const now = this.clock.nowSeconds();
    try {
      const proof = verifyDpopProof({
        proof: req.dpopHeader,
        method: req.method,
        url: `${this.config.issuer}${req.path}`,
        now,
        maxAgeSeconds: window,
        ...(req.accessToken === undefined ? {} : { accessToken: req.accessToken }),
      });
      const fresh = await this.jti.consume(
        "dpop",
        proof.jti,
        new Date((proof.iat + window * 2) * 1000),
      );
      if (!fresh) throw new GuardianError("DPOP_REPLAY");
      return proof.jkt;
    } catch (e) {
      throw new OAuthError("invalid_dpop_proof", {
        reason: e instanceof GuardianError ? e.code : "DPOP_INVALID",
      });
    }
  }

  /** Aplica la política del cliente: exigir prueba si `dpopRequired`. */
  requireIfConfigured(required: boolean, jkt: string | undefined): void {
    if (required && jkt === undefined) {
      throw new OAuthError("invalid_dpop_proof", { reason: "DPOP_REQUIRED" });
    }
  }
}
