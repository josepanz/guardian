// Módulo de OAuth 2.1: cablea validación de clientes, grants, interacciones, sesión BFF y
// protocolos auxiliares. Patrón: composición por registro — los grants y las fuentes de
// identidad se inyectan como listas (`GRANT_HANDLERS`, `IDENTITY_SOURCES`); agregar uno es
// registrarlo acá, sin tocar el endpoint ni el servicio de autenticación.
import { Module } from "@nestjs/common";
import { AttestationModule } from "../attestation/attestation.module";
import { AppAttestationChallengeIssuer } from "../grants/app-attestation-challenge.issuer";
import { AppAttestationChallengeService } from "../grants/app-attestation-challenge.service";
import { AppAttestationRateLimiter } from "../grants/app-attestation-rate-limiter";
import { AppAttestationGrant } from "../grants/app-attestation.grant";
import { OAuthPrimitivesModule } from "./oauth-primitives.module";
import { AppleNotificationsService } from "../federation/apple-notifications.service";
import { FederationService } from "../federation/federation.service";
import { SourceSecretService } from "../identity/source-secret.service";
import { LdapIdentitySource } from "../identity/sources/ldap-identity.source";
import { RemoteVerifierSource } from "../identity/sources/remote-verifier.source";
import { EmailRulesModule } from "../email-rules/email-rules.module";
import { JitModule } from "../jit/jit.module";
import { LegalModule } from "../legal/legal.module";
import { MfaModule } from "../mfa/mfa.module";
import { OutboundModule } from "../outbound/outbound.module";
import { SsoService } from "../session/sso.service";
import { DetachedTasks } from "../../common/detached-tasks";
import { AccountService } from "../users/account.service";
import { LoginIpGuard } from "../users/login-ip-guard.service";
import { PasswordPolicyService } from "../users/password-policy.service";
import { UserTokenService } from "../users/user-token.service";
import { ClientPolicyModule } from "../api-clients/client-policy.module";
import { PrismaApiKeyRegistry } from "../clients/api-key.registry";
import { ClientAuthService } from "../clients/client-auth.service";
import { DeviceAuthorizationService } from "../device/device-authorization.service";
import { DeviceCodeGrant } from "../grants/device-code.grant";
import { SessionTokenIssuer } from "../grants/session-token.issuer";
import { AuthorizationCodeGrant } from "../grants/authorization-code.grant";
import { ClientCredentialsGrant } from "../grants/client-credentials.grant";
import { GRANT_HANDLERS } from "../grants/grant";
import { JwtBearerGrant } from "../grants/jwt-bearer.grant";
import { RefreshTokenGrant } from "../grants/refresh-token.grant";
import { TokenEndpointService } from "../grants/token-endpoint.service";
import { TokenExchangeGrant } from "../grants/token-exchange.grant";
import { TokenResponseService } from "../grants/token-response.service";
import { TrustedIssuerService } from "../grants/trusted-issuer.service";
import { AuthenticationService } from "../identity/authentication.service";
import { IDENTITY_SOURCES } from "../identity/identity-source";
import { InternalIdentitySource } from "../identity/internal-identity.source";
import { AuthorizationCodeIssuer } from "../interaction/authorization-code.issuer";
import { AuthorizeRequestService } from "../interaction/authorize-request.service";
import { AuthorizeService } from "../interaction/authorize.service";
import { InteractionService } from "../interaction/interaction.service";
import { AccountNoticesService } from "../users/account-notices.service";
import { MfaFlowService } from "../interaction/mfa-flow.service";
import { PasskeyLoginService } from "../interaction/passkey-login.service";
import { WebauthnChallengeService } from "../mfa/webauthn-challenge.service";
import { BffLoginService } from "../session/bff-login.service";
import { SelfServiceService } from "../users/self-service.service";
import { ParService } from "../interaction/par.service";
import { CsrfService } from "../session/csrf.service";
import { SessionCookiesService } from "../session/session-cookies.service";
import { SessionService } from "../session/session.service";
import { SigningKeysModule } from "../signing-keys/signing-keys.module";
import { BrandingService } from "../tenants/branding.service";
import { TenantService } from "../tenants/tenant.service";
import { AccessTokenVerifierService } from "../tokens/access-token-verifier.service";
import { DpopService } from "../tokens/dpop.service";
import { AttributesModule } from "../attributes/attributes.module";
import { ResourcesModule } from "../resources/resources.module";
import { TokenIssuerService } from "../tokens/token-issuer.service";
import { TokenProfileService } from "../tokens/token-profile.service";
import { IntrospectionService } from "./introspection.service";
import { LogoutService } from "./logout.service";
import { RevocationService } from "./revocation.service";
import { UserinfoService } from "./userinfo.service";

const GRANTS = [
  AuthorizationCodeGrant,
  DeviceCodeGrant,
  ClientCredentialsGrant,
  RefreshTokenGrant,
  TokenExchangeGrant,
  JwtBearerGrant,
  AppAttestationGrant,
];

@Module({
  imports: [
    SigningKeysModule,
    OutboundModule,
    JitModule,
    ClientPolicyModule,
    MfaModule,
    EmailRulesModule,
    ResourcesModule,
    AttributesModule,
    LegalModule,
    OAuthPrimitivesModule,
    AttestationModule,
  ],
  providers: [
    AppAttestationChallengeService,
    AppAttestationChallengeIssuer,
    AppAttestationRateLimiter,
    TenantService,
    BrandingService,
    PrismaApiKeyRegistry,
    ClientAuthService,
    SourceSecretService,
    InternalIdentitySource,
    LdapIdentitySource,
    RemoteVerifierSource,
    FederationService,
    AppleNotificationsService,
    {
      provide: IDENTITY_SOURCES,
      useFactory: (...sources: unknown[]) => sources,
      inject: [InternalIdentitySource, LdapIdentitySource, RemoteVerifierSource],
    },
    AuthenticationService,
    SessionService,
    SsoService,
    PasswordPolicyService,
    UserTokenService,
    LoginIpGuard,
    DetachedTasks,
    AccountService,
    CsrfService,
    SessionCookiesService,
    TokenIssuerService,
    SessionTokenIssuer,
    DeviceAuthorizationService,
    TokenProfileService,
    AccessTokenVerifierService,
    DpopService,
    TrustedIssuerService,
    ...GRANTS,
    {
      provide: GRANT_HANDLERS,
      useFactory: (...handlers: unknown[]) => handlers,
      inject: GRANTS,
    },
    TokenEndpointService,
    TokenResponseService,
    AuthorizeRequestService,
    ParService,
    InteractionService,
    AccountNoticesService,
    MfaFlowService,
    PasskeyLoginService,
    WebauthnChallengeService,
    BffLoginService,
    SelfServiceService,
    AuthorizeService,
    AuthorizationCodeIssuer,
    IntrospectionService,
    RevocationService,
    UserinfoService,
    LogoutService,
  ],
  exports: [
    ClientAuthService,
    TenantService,
    BrandingService,
    CsrfService,
    SessionCookiesService,
    SessionService,
    SsoService,
    AccountService,
    FederationService,
    AppleNotificationsService,
    SourceSecretService,
    PasswordPolicyService,
    AccessTokenVerifierService,
    DeviceAuthorizationService,
    TokenEndpointService,
    TokenResponseService,
    AuthorizeService,
    AuthorizeRequestService,
    AuthorizationCodeIssuer,
    OAuthPrimitivesModule,
    AppAttestationChallengeIssuer,
    ParService,
    InteractionService,
    MfaFlowService,
    PasskeyLoginService,
    BffLoginService,
    SelfServiceService,
    IntrospectionService,
    RevocationService,
    UserinfoService,
    LogoutService,
  ],
})
export class OAuthModule {}
