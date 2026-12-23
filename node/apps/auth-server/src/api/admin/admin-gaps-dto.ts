// DTO de entrada de la administración restante (oleada 14f): clientes OAuth, emisores de confianza,
// webhooks, reglas `map`, política de doble control y retiro de claves. Patrón: validación de forma en
// el borde con class-validator (whitelist + forbidNonWhitelisted: un campo no declarado es 400 y nunca
// se refleja el valor); las reglas de negocio (redirect URIs exactas, allowlists, RE2, rangos) las
// valida el servicio y responden 422 con razones cerradas.
import { Type } from "class-transformer";
import {
  ArrayMaxSize,
  IsArray,
  IsBoolean,
  IsIn,
  IsInt,
  IsISO8601,
  IsObject,
  IsOptional,
  IsString,
  Matches,
  Max,
  MaxLength,
  Min,
  MinLength,
} from "class-validator";

import { PageQuery } from "./admin-dto";

const URI_LIST = { each: true } as const;

// ------------------------------------------------------------------ clientes OAuth

export class CreateOAuthClientDto {
  @IsString()
  @MinLength(1)
  @MaxLength(120)
  name!: string;

  @IsIn(["public", "confidential"])
  type!: "public" | "confidential";

  @IsOptional()
  @IsIn(["web", "native"])
  applicationType?: "web" | "native";

  @IsOptional()
  @IsBoolean()
  trustedFirstParty?: boolean;

  @IsOptional()
  @IsString()
  @MaxLength(32)
  tokenEndpointAuthMethod?: string;

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(21)
  @IsString(URI_LIST)
  @MaxLength(2048, URI_LIST)
  redirectUris?: string[];

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(21)
  @IsString(URI_LIST)
  @MaxLength(2048, URI_LIST)
  postLogoutRedirectUris?: string[];

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(21)
  @IsString(URI_LIST)
  @MaxLength(2048, URI_LIST)
  allowedOrigins?: string[];

  @IsArray()
  @ArrayMaxSize(10)
  @IsString({ each: true })
  @MaxLength(128, { each: true })
  grantTypes!: string[];

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(51)
  @IsString({ each: true })
  @MaxLength(128, { each: true })
  scopes?: string[];

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(21)
  @IsString(URI_LIST)
  @MaxLength(2048, URI_LIST)
  audiences?: string[];

  @IsOptional()
  @IsIn(["embedded", "reference"])
  tokenMode?: "embedded" | "reference";

  @IsOptional()
  @IsBoolean()
  requireConsent?: boolean;

  @IsOptional()
  @IsBoolean()
  dpopRequired?: boolean;

  @IsOptional()
  @IsBoolean()
  cookieSession?: boolean;

  @IsOptional()
  @IsIn(["classic", "hybrid", "pq"])
  tokenProfile?: "classic" | "hybrid" | "pq" | null;

  @IsOptional()
  @IsInt()
  @Min(0)
  @Max(31_536_000)
  accessTokenTtlSeconds?: number;

  @IsOptional()
  @IsInt()
  @Min(0)
  @Max(63_072_000)
  refreshAbsoluteTtlSeconds?: number;

  @IsOptional()
  @IsInt()
  @Min(0)
  @Max(63_072_000)
  refreshIdleTtlSeconds?: number;

  /** Política MFA del cliente (forma validada por el servicio: 422 con razones cerradas). */
  @IsOptional()
  @IsObject()
  mfa?: Record<string, unknown>;

  /** Atestación de app (solo nativos; forma validada por el servicio: 422 con razones cerradas). */
  @IsOptional()
  @IsObject()
  attestation?: Record<string, unknown>;

  /** `private_key_jwt`: JWK pública inicial (el contenido lo valida el core). */
  @IsOptional()
  @IsObject()
  publicJwk?: Record<string, unknown>;

  /** Atributos extensibles (oleada 22): solo claves declaradas por el tenant; `null` borra un campo. */
  @IsOptional()
  @IsObject()
  attributes?: Record<string, unknown>;
}

/** `type` y `tokenEndpointAuthMethod` no cambian: un cliente se crea de nuevo (whitelist los rechaza). */
export class UpdateOAuthClientDto {
  /** Política MFA del cliente; `null` la quita (el cliente deja de aportar política). */
  @IsOptional()
  @IsObject()
  mfa?: Record<string, unknown> | null;

  /** Atestación de app del cliente nativo; `null` la quita (vuelve a `off`). */
  @IsOptional()
  @IsObject()
  attestation?: Record<string, unknown> | null;

  /** Atributos extensibles (oleada 22): solo claves declaradas por el tenant; `null` borra un campo. */
  @IsOptional()
  @IsObject()
  attributes?: Record<string, unknown>;

  @IsOptional()
  @IsString()
  @MinLength(1)
  @MaxLength(120)
  name?: string;

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(21)
  @IsString(URI_LIST)
  @MaxLength(2048, URI_LIST)
  redirectUris?: string[];

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(21)
  @IsString(URI_LIST)
  @MaxLength(2048, URI_LIST)
  postLogoutRedirectUris?: string[];

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(21)
  @IsString(URI_LIST)
  @MaxLength(2048, URI_LIST)
  allowedOrigins?: string[];

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(10)
  @IsString({ each: true })
  @MaxLength(128, { each: true })
  grantTypes?: string[];

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(51)
  @IsString({ each: true })
  @MaxLength(128, { each: true })
  scopes?: string[];

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(21)
  @IsString(URI_LIST)
  @MaxLength(2048, URI_LIST)
  audiences?: string[];

  @IsOptional()
  @IsIn(["embedded", "reference"])
  tokenMode?: "embedded" | "reference";

  @IsOptional()
  @IsBoolean()
  trustedFirstParty?: boolean;

  @IsOptional()
  @IsBoolean()
  requireConsent?: boolean;

  @IsOptional()
  @IsBoolean()
  dpopRequired?: boolean;

  @IsOptional()
  @IsBoolean()
  cookieSession?: boolean;

  @IsOptional()
  @IsIn(["classic", "hybrid", "pq"])
  tokenProfile?: "classic" | "hybrid" | "pq" | null;

  @IsOptional()
  @IsInt()
  @Min(0)
  @Max(31_536_000)
  accessTokenTtlSeconds?: number;

  @IsOptional()
  @IsInt()
  @Min(0)
  @Max(63_072_000)
  refreshAbsoluteTtlSeconds?: number;

  @IsOptional()
  @IsInt()
  @Min(0)
  @Max(63_072_000)
  refreshIdleTtlSeconds?: number;
}

export class StatusDto {
  @IsIn(["active", "suspended"])
  status!: "active" | "suspended";
}

export class GraceDto {
  /** Cuánto sigue valiendo lo anterior (0 a 30 días; 0 = revocado ya). */
  @IsOptional()
  @IsInt()
  @Min(0)
  @Max(2_592_000)
  graceSeconds?: number;
}

export class AddJwkDto {
  @IsObject()
  publicJwk!: Record<string, unknown>;
}

// ------------------------------------------------------------------ emisores de confianza

export class CreateTrustedIssuerDto {
  @IsString()
  @MinLength(1)
  @MaxLength(512)
  issuer!: string;

  /** `{ keys: [...] }` con solo claves públicas; el contenido lo valida el servicio. */
  @IsObject()
  jwks!: Record<string, unknown>;

  @IsArray()
  @ArrayMaxSize(3)
  @IsString({ each: true })
  @MaxLength(16, { each: true })
  allowedAlgs!: string[];

  @IsArray()
  @ArrayMaxSize(21)
  @IsString({ each: true })
  @MaxLength(2048, { each: true })
  allowedAudiences!: string[];

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(51)
  @IsString({ each: true })
  @MaxLength(128, { each: true })
  allowedClientIds?: string[];

  @IsOptional()
  @IsString()
  @MaxLength(64)
  subjectClaim?: string;

  @IsOptional()
  @IsObject()
  requiredClaims?: Record<string, unknown>;

  @IsOptional()
  @IsObject()
  claimMapping?: Record<string, unknown>;

  @IsOptional()
  @IsString()
  @MaxLength(64)
  identitySourceId?: string;
}

/** El `issuer` no cambia (es la identidad del emisor): se registra otro. */
export class UpdateTrustedIssuerDto {
  @IsOptional()
  @IsObject()
  jwks?: Record<string, unknown>;

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(3)
  @IsString({ each: true })
  @MaxLength(16, { each: true })
  allowedAlgs?: string[];

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(21)
  @IsString({ each: true })
  @MaxLength(2048, { each: true })
  allowedAudiences?: string[];

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(51)
  @IsString({ each: true })
  @MaxLength(128, { each: true })
  allowedClientIds?: string[];

  @IsOptional()
  @IsString()
  @MaxLength(64)
  subjectClaim?: string;

  @IsOptional()
  @IsObject()
  requiredClaims?: Record<string, unknown>;

  @IsOptional()
  @IsObject()
  claimMapping?: Record<string, unknown>;

  @IsOptional()
  @IsString()
  @MaxLength(64)
  identitySourceId?: string;
}

// ------------------------------------------------------------------ webhooks

export class CreateWebhookDto {
  @IsString()
  @MinLength(1)
  @MaxLength(120)
  name!: string;

  @IsString()
  @MaxLength(2048)
  url!: string;

  @IsArray()
  @ArrayMaxSize(51)
  @IsString({ each: true })
  @MaxLength(64, { each: true })
  events!: string[];

  @IsOptional()
  @IsIn(["active", "paused", "disabled"])
  status?: "active" | "paused" | "disabled";

  @IsOptional()
  @IsInt()
  @Min(0)
  @Max(1000)
  maxRetries?: number;

  @IsOptional()
  @IsInt()
  @Min(0)
  @Max(10_000_000)
  backoffBaseMs?: number;

  @IsOptional()
  @IsInt()
  @Min(0)
  @Max(10_000_000)
  backoffMaxMs?: number;
}

export class UpdateWebhookDto {
  @IsOptional()
  @IsString()
  @MinLength(1)
  @MaxLength(120)
  name?: string;

  @IsOptional()
  @IsString()
  @MaxLength(2048)
  url?: string;

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(51)
  @IsString({ each: true })
  @MaxLength(64, { each: true })
  events?: string[];

  @IsOptional()
  @IsInt()
  @Min(0)
  @Max(1000)
  maxRetries?: number;

  @IsOptional()
  @IsInt()
  @Min(0)
  @Max(10_000_000)
  backoffBaseMs?: number;

  @IsOptional()
  @IsInt()
  @Min(0)
  @Max(10_000_000)
  backoffMaxMs?: number;
}

export class WebhookDeliveriesQuery extends PageQuery {
  @IsOptional()
  @IsIn(["pending", "delivered", "failed", "discarded"])
  status?: "pending" | "delivered" | "failed" | "discarded";

  @IsOptional()
  @IsString()
  @MaxLength(64)
  type?: string;

  @IsOptional()
  @IsISO8601()
  from?: string;

  @IsOptional()
  @IsISO8601()
  to?: string;
}

export class WebhookStatusDto {
  @IsIn(["active", "paused", "disabled"])
  status!: "active" | "paused" | "disabled";
}

// ------------------------------------------------------------------ reglas map

const OPERATORS = ["equals", "suffix", "glob", "regex"] as const;
const ACTIONS = ["assign_role", "add_claim", "set_attribute"] as const;

export class CreateMapRuleDto {
  @IsString()
  @MaxLength(64)
  attribute!: string;

  @IsIn(OPERATORS)
  operator!: (typeof OPERATORS)[number];

  @IsString()
  @MaxLength(512)
  pattern!: string;

  @IsIn(ACTIONS)
  action!: (typeof ACTIONS)[number];

  /** `assign_role`: id público del rol; `add_claim`: nombre del claim (en la allowlist); `set_attribute`: clave del atributo extensible del usuario. */
  @IsString()
  @MaxLength(64)
  target!: string;

  @IsOptional()
  @IsString()
  @MaxLength(512)
  claimValue?: string;

  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(0)
  @Max(10_000)
  priority?: number;

  @IsOptional()
  @IsBoolean()
  enabled?: boolean;
}

export class UpdateMapRuleDto {
  @IsOptional()
  @IsString()
  @MaxLength(64)
  attribute?: string;

  @IsOptional()
  @IsIn(OPERATORS)
  operator?: (typeof OPERATORS)[number];

  @IsOptional()
  @IsString()
  @MaxLength(512)
  pattern?: string;

  @IsOptional()
  @IsIn(ACTIONS)
  action?: (typeof ACTIONS)[number];

  @IsOptional()
  @IsString()
  @MaxLength(64)
  target?: string;

  @IsOptional()
  @IsString()
  @MaxLength(512)
  claimValue?: string;

  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(0)
  @Max(10_000)
  priority?: number;

  @IsOptional()
  @IsBoolean()
  enabled?: boolean;

  @IsOptional()
  @IsIn(["active", "disabled"])
  status?: "active" | "disabled";
}

// ------------------------------------------------------------------ doble control

export class MakerCheckerPolicyDto {
  @IsOptional()
  @IsBoolean()
  enabled?: boolean;

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(10)
  @IsString({ each: true })
  @Matches(/^[a-z][a-z-]*\.[a-z][a-z-]*$/, { each: true })
  actions?: string[];
}
