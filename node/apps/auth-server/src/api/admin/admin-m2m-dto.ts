// DTO de entrada de la administración M2M: Sources, Consumers, ClientProfiles y API Clients.
// Patrón: validación en el borde con class-validator (el pipe global usa whitelist +
// forbidNonWhitelisted: un campo no declarado es 400 y nunca se refleja el valor recibido).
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
import { IncludeDeletedQuery } from "./admin-dto";

const NAME = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,118}[A-Za-z0-9]$|^[A-Za-z0-9]$/;
const SCOPE = /^[a-z][a-z0-9-]*:([a-z][a-z0-9-]*|\*)$/;
const AUTH_MODES = ["basic", "api_key", "client_credentials", "signed"] as const;
const TOKEN_AUTH_METHODS = [
  "client_secret_basic",
  "client_secret_post",
  "private_key_jwt",
] as const;
const MAX_GRACE_SECONDS = 2_592_000;

export class CreateM2mSourceDto {
  @Matches(NAME)
  name!: string;

  @IsString()
  @MinLength(1)
  @MaxLength(512)
  audience!: string;
}

export class UpdateM2mSourceDto {
  @IsOptional()
  @Matches(NAME)
  name?: string;

  @IsOptional()
  @IsString()
  @MinLength(1)
  @MaxLength(512)
  audience?: string;

  @IsOptional()
  @IsIn(["active", "suspended"])
  status?: "active" | "suspended";
}

export class CreateConsumerDto {
  @Matches(NAME)
  name!: string;

  @IsOptional()
  @IsString()
  @MaxLength(500)
  description?: string;
}

export class UpdateConsumerDto {
  @IsOptional()
  @Matches(NAME)
  name?: string;

  @IsOptional()
  @IsString()
  @MaxLength(500)
  description?: string;

  @IsOptional()
  @IsIn(["active", "suspended"])
  status?: "active" | "suspended";
}

export class CreateProfileDto {
  @Matches(NAME)
  name!: string;

  @IsOptional()
  @IsString()
  @MaxLength(500)
  description?: string;

  @IsArray()
  @ArrayMaxSize(4)
  @IsIn(AUTH_MODES, { each: true })
  allowedAuthModes!: ("basic" | "api_key" | "client_credentials" | "signed")[];

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(3)
  @IsIn(TOKEN_AUTH_METHODS, { each: true })
  allowedTokenAuthMethods?: string[];

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(50)
  @Matches(SCOPE, { each: true })
  defaultScopes?: string[];

  @IsOptional()
  @IsBoolean()
  requireIp?: boolean;

  @IsOptional()
  @IsInt()
  @Min(1)
  @Max(100_000)
  rateLimitPerMinute?: number;

  @IsOptional()
  @IsInt()
  @Min(0)
  @Max(100_000)
  burst?: number;

  @IsOptional()
  @IsBoolean()
  requireExpiry?: boolean;

  @IsOptional()
  @IsInt()
  @Min(1)
  @Max(3650)
  maxExpiryDays?: number;

  @IsOptional()
  @IsBoolean()
  enabled?: boolean;
}

export class UpdateProfileDto {
  @IsOptional()
  @IsString()
  @MaxLength(500)
  description?: string;

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(4)
  @IsIn(AUTH_MODES, { each: true })
  allowedAuthModes?: ("basic" | "api_key" | "client_credentials" | "signed")[];

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(3)
  @IsIn(TOKEN_AUTH_METHODS, { each: true })
  allowedTokenAuthMethods?: string[];

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(50)
  @Matches(SCOPE, { each: true })
  defaultScopes?: string[];

  @IsOptional()
  @IsBoolean()
  requireIp?: boolean;

  @IsOptional()
  @IsInt()
  @Min(1)
  @Max(100_000)
  rateLimitPerMinute?: number;

  @IsOptional()
  @IsInt()
  @Min(0)
  @Max(100_000)
  burst?: number;

  @IsOptional()
  @IsBoolean()
  requireExpiry?: boolean;

  @IsOptional()
  @IsInt()
  @Min(1)
  @Max(3650)
  maxExpiryDays?: number;

  @IsOptional()
  @IsBoolean()
  enabled?: boolean;

  /** Activar o inactivar (equivale a `enabled`); si vienen los dos, manda `status`. */
  @IsOptional()
  @IsIn(["active", "disabled"])
  status?: "active" | "disabled";
}

abstract class ApiClientSettingsDto {
  @IsOptional()
  @IsArray()
  @ArrayMaxSize(4)
  @IsIn(AUTH_MODES, { each: true })
  allowedAuthModes?: ("basic" | "api_key" | "client_credentials" | "signed")[];

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(50)
  @Matches(SCOPE, { each: true })
  scopes?: string[];

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(50)
  @IsString({ each: true })
  @MaxLength(64, { each: true })
  allowedIps?: string[];

  @IsOptional()
  @IsInt()
  @Min(1)
  @Max(100_000)
  rateLimitPerMinute?: number;

  @IsOptional()
  @IsInt()
  @Min(0)
  @Max(100_000)
  burst?: number;

  @IsOptional()
  @IsIn(TOKEN_AUTH_METHODS)
  tokenAuthMethod?: string;

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(20)
  @IsString({ each: true })
  @MaxLength(512, { each: true })
  audiences?: string[];

  @IsOptional()
  @IsObject()
  publicJwk?: Record<string, unknown>;
}

export class CreateApiClientDto extends ApiClientSettingsDto {
  @Matches(NAME)
  name!: string;

  @IsString()
  @MaxLength(64)
  consumerId!: string;

  @IsOptional()
  @IsString()
  @MaxLength(64)
  profileId?: string;

  @IsOptional()
  @IsISO8601({ strict: true })
  expiresAt?: string;
}

export class UpdateApiClientDto extends ApiClientSettingsDto {
  @IsOptional()
  @Matches(NAME)
  name?: string;

  @IsOptional()
  @IsString()
  @MaxLength(64)
  profileId?: string;

  /** ISO 8601 o `null` para quitar el vencimiento (si el perfil lo permite). */
  @IsOptional()
  @IsISO8601({ strict: true })
  expiresAt?: string | null;
}

export class ApiClientListQuery extends IncludeDeletedQuery {
  @IsOptional()
  @IsIn(["active", "suspended", "revoked"])
  status?: "active" | "suspended" | "revoked";

  @IsOptional()
  @IsString()
  @MaxLength(64)
  consumerId?: string;
}

export class ApiClientStatusDto {
  @IsIn(["active", "suspended", "revoked"])
  status!: "active" | "suspended" | "revoked";

  /** Obligatorio para suspender o revocar (queda en la auditoría y en `statusReason`). */
  @IsOptional()
  @IsString()
  @MinLength(1)
  @MaxLength(200)
  reason?: string;
}

export class RegenerateSecretDto {
  /** Cuánto sigue válido el secreto anterior (0 a 30 días; default 0 = revocado ya). */
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(0)
  @Max(MAX_GRACE_SECONDS)
  graceSeconds?: number;
}

export class AddCredentialDto {
  @IsIn(["api_key", "public_key"])
  type!: "api_key" | "public_key";

  @IsOptional()
  @IsObject()
  publicJwk?: Record<string, unknown>;
}

export class RotateCredentialDto extends RegenerateSecretDto {
  /** Clave pública nueva (solo para credenciales `public_key`). */
  @IsOptional()
  @IsObject()
  publicJwk?: Record<string, unknown>;
}

export class RevokeCredentialDto {
  @IsOptional()
  @IsString()
  @MaxLength(200)
  reason?: string;
}
