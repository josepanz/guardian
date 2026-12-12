// Documentos de discovery (OIDC Discovery 1.0 y RFC 8414). Patrón: builder puro sobre el issuer —
// SOLO anuncia lo que existe al final de esta oleada: issuer, jwks_uri y los algoritmos de firma
// publicados. Los endpoints de autorización, token, introspección, etc. se agregan en la oleada 5
// junto con su implementación; anunciar uno inexistente rompe a los clientes que confían en él.
import { Inject, Injectable } from "@nestjs/common";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { SigningKeysService } from "../signing-keys/signing-keys.service";

export interface DiscoveryDocument {
  readonly issuer: string;
  readonly jwks_uri: string;
  readonly response_types_supported: readonly string[];
  readonly subject_types_supported?: readonly string[];
  readonly id_token_signing_alg_values_supported?: readonly string[];
}

@Injectable()
export class DiscoveryService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly signingKeys: SigningKeysService,
  ) {}

  private base(): Pick<DiscoveryDocument, "issuer" | "jwks_uri" | "response_types_supported"> {
    return {
      issuer: this.config.issuer,
      jwks_uri: `${this.config.issuer}/.well-known/jwks.json`,
      // Vacío hasta la oleada 5: todavía no hay endpoint de autorización.
      response_types_supported: [],
    };
  }

  async openidConfiguration(): Promise<DiscoveryDocument> {
    return {
      ...this.base(),
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: await this.signingKeys.publishedAlgorithms(),
    };
  }

  oauthAuthorizationServer(): DiscoveryDocument {
    return this.base();
  }
}
