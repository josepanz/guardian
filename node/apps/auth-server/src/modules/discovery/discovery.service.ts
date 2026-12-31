// Documentos de discovery (OIDC Discovery 1.0 y RFC 8414). Patrón: builder puro sobre el issuer —
// anuncia SOLO lo que existe: los endpoints y capacidades de la oleada 5. Lo que no está
// implementado (device_authorization, mTLS, request objects) NO se anuncia: un endpoint
// anunciado e inexistente rompe a los clientes que confían en el documento.
import { ACR_VALUES_SUPPORTED } from "../mfa/acr";
import { Inject, Injectable } from "@nestjs/common";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { SigningKeysService } from "../signing-keys/signing-keys.service";

export interface DiscoveryDocument {
  readonly issuer: string;
  readonly jwks_uri: string;
  readonly authorization_endpoint: string;
  readonly token_endpoint: string;
  readonly introspection_endpoint: string;
  readonly revocation_endpoint: string;
  readonly pushed_authorization_request_endpoint: string;
  readonly device_authorization_endpoint: string;
  readonly userinfo_endpoint: string;
  readonly end_session_endpoint: string;
  readonly response_types_supported: readonly string[];
  readonly response_modes_supported: readonly string[];
  readonly grant_types_supported: readonly string[];
  readonly token_endpoint_auth_methods_supported: readonly string[];
  readonly token_endpoint_auth_signing_alg_values_supported: readonly string[];
  readonly introspection_endpoint_auth_methods_supported: readonly string[];
  readonly revocation_endpoint_auth_methods_supported: readonly string[];
  readonly code_challenge_methods_supported: readonly string[];
  readonly dpop_signing_alg_values_supported: readonly string[];
  readonly scopes_supported: readonly string[];
  readonly authorization_response_iss_parameter_supported: boolean;
  readonly subject_types_supported?: readonly string[];
  readonly id_token_signing_alg_values_supported?: readonly string[];
  readonly claims_supported?: readonly string[];
  readonly acr_values_supported?: readonly string[];
}

const CLIENT_AUTH = [
  "client_secret_basic",
  "client_secret_post",
  "private_key_jwt",
  "gak1_api_key",
];

@Injectable()
export class DiscoveryService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly signingKeys: SigningKeysService,
  ) {}

  private base(): DiscoveryDocument {
    const iss = this.config.issuer;
    return {
      issuer: iss,
      jwks_uri: `${iss}/.well-known/jwks.json`,
      authorization_endpoint: `${iss}/oauth2/authorize`,
      token_endpoint: `${iss}/oauth2/token`,
      introspection_endpoint: `${iss}/oauth2/introspect`,
      revocation_endpoint: `${iss}/oauth2/revoke`,
      pushed_authorization_request_endpoint: `${iss}/oauth2/par`,
      // Device grant (RFC 8628): lo habilita cada cliente con el grant en `grantTypes`.
      device_authorization_endpoint: `${iss}/oauth2/device_authorization`,
      userinfo_endpoint: `${iss}/userinfo`,
      end_session_endpoint: `${iss}/oauth2/logout`,
      // `implicit` y `password` están prohibidos: ni `token`/`id_token` ni esos grants.
      response_types_supported: ["code"],
      response_modes_supported: ["query"],
      grant_types_supported: [
        "authorization_code",
        "client_credentials",
        "refresh_token",
        "urn:ietf:params:oauth:grant-type:token-exchange",
        "urn:ietf:params:oauth:grant-type:jwt-bearer",
        "urn:ietf:params:oauth:grant-type:device_code",
        "urn:guardian:grant-type:app-attestation",
      ],
      token_endpoint_auth_methods_supported: ["none", ...CLIENT_AUTH],
      token_endpoint_auth_signing_alg_values_supported: ["ES256", "EdDSA", "RS256"],
      introspection_endpoint_auth_methods_supported: CLIENT_AUTH,
      revocation_endpoint_auth_methods_supported: ["none", ...CLIENT_AUTH],
      code_challenge_methods_supported: ["S256"],
      dpop_signing_alg_values_supported: ["ES256", "EdDSA"],
      scopes_supported: ["openid", "profile", "email"],
      authorization_response_iss_parameter_supported: true,
    };
  }

  async openidConfiguration(): Promise<DiscoveryDocument> {
    return {
      ...this.base(),
      subject_types_supported: ["public"],
      acr_values_supported: ACR_VALUES_SUPPORTED,
      id_token_signing_alg_values_supported: await this.signingKeys.publishedAlgorithms(),
      claims_supported: [
        "sub",
        "iss",
        "aud",
        "exp",
        "iat",
        "auth_time",
        "nonce",
        "sid",
        "amr",
        "acr",
        "email",
        "email_verified",
        "name",
      ],
    };
  }

  oauthAuthorizationServer(): DiscoveryDocument {
    return this.base();
  }
}
