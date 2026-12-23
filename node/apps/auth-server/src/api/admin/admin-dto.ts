// DTO de entrada de la API de administración. Patrón: validación en el borde con class-validator
// (el pipe global usa whitelist + forbidNonWhitelisted: un campo no declarado es 400 y nunca se
// refleja el valor recibido).
import { Transform, Type } from "class-transformer";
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

export class PageQuery {
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  @Max(100)
  limit?: number;

  @IsOptional()
  @IsString()
  @MaxLength(128)
  cursor?: string;
}

/** Listado con la opción de ver lo borrado (exige el permiso de auditoría, se resuelve en el controlador). */
export class IncludeDeletedQuery extends PageQuery {
  @IsOptional()
  @Transform(({ value }: { value: unknown }) =>
    value === "true" ? true : value === "false" ? false : value,
  )
  @IsBoolean()
  includeDeleted?: boolean;
}

/** Listado de usuarios con filtro opcional por un atributo extensible declarado (`attrKey=attrValue`). */
export class UsersQuery extends IncludeDeletedQuery {
  @IsOptional()
  @IsString()
  @MaxLength(64)
  attrKey?: string;

  @IsOptional()
  @IsString()
  @MaxLength(1000)
  attrValue?: string;
}

export class MakerCheckerQuery extends PageQuery {
  @IsOptional()
  @IsIn(["pending", "approved", "rejected", "expired"])
  status?: "pending" | "approved" | "rejected" | "expired";
}

const SLUG = /^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$/;

export class CreateTenantDto {
  @Matches(SLUG)
  slug!: string;

  @IsString()
  @MinLength(1)
  @MaxLength(120)
  name!: string;
}

/** Alta de membresía: los atributos extensibles de la membresía son opcionales. */
export class MembershipDto {
  @IsOptional()
  @IsObject()
  attributes?: Record<string, unknown>;
}

export class UpdateMembershipDto {
  @IsObject()
  attributes!: Record<string, unknown>;
}

export class UpdateTenantDto {
  @IsOptional()
  @IsString()
  @MinLength(1)
  @MaxLength(120)
  name?: string;

  @IsOptional()
  @IsIn(["active", "suspended"])
  status?: "active" | "suspended";

  /** Política MFA del tenant y de sus roles (se valida en el servicio con `validateMfaPolicyDocument`). */
  @IsOptional()
  @IsObject()
  mfa?: Record<string, unknown>;

  /** Habilita el login sin contraseña con passkey (WebAuthn) como primer factor. */
  @IsOptional()
  @IsBoolean()
  passkeyLogin?: boolean;

  /** Autoregistro de cuentas (`settings.registration.enabled`): apagado por defecto. */
  @IsOptional()
  @IsBoolean()
  registrationEnabled?: boolean;

  /** Perfil de firma de tokens del tenant (spec/PQ-PROFILES): `classic` por defecto. */
  @IsOptional()
  @IsIn(["classic", "hybrid", "pq"])
  tokenProfile?: "classic" | "hybrid" | "pq";

  /** Parche de atributos extensibles del tenant (oleada 22). */
  @IsOptional()
  @IsObject()
  attributes?: Record<string, unknown>;
}

const trim = ({ value }: { value: unknown }): unknown =>
  typeof value === "string" ? value.trim() : value;

export class CreateUserDto {
  @Transform(trim)
  @IsString()
  @MaxLength(254)
  @Matches(/^[^\s@]{1,64}@[^\s@]{1,189}$/)
  email!: string;

  @IsOptional()
  @IsString()
  @MaxLength(100)
  displayName?: string;

  @IsOptional()
  @IsString()
  @MaxLength(512)
  password?: string;

  /** Atributos extensibles (oleada 22): solo claves declaradas por el tenant. */
  @IsOptional()
  @IsObject()
  attributes?: Record<string, unknown>;
}

export class UpdateUserDto {
  @IsOptional()
  @IsString()
  @MaxLength(100)
  displayName?: string;

  @IsOptional()
  @IsIn(["active", "disabled"])
  status?: "active" | "disabled";

  /** Parche de atributos extensibles: `null` en un campo lo borra. */
  @IsOptional()
  @IsObject()
  attributes?: Record<string, unknown>;
}

const PERMISSION_KEY = /^[a-z][a-z0-9-]*:([a-z][a-z0-9-]*|\*)$/;

export class CreateRoleDto {
  @IsString()
  @MinLength(1)
  @MaxLength(64)
  name!: string;

  @IsOptional()
  @IsString()
  @MaxLength(200)
  description?: string;

  @IsOptional()
  @IsBoolean()
  privileged?: boolean;

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(200)
  @Matches(PERMISSION_KEY, { each: true })
  permissions?: string[];

  /** Atributos extensibles del rol (oleada 22). */
  @IsOptional()
  @IsObject()
  attributes?: Record<string, unknown>;
}

export class UpdateRoleDto {
  @IsOptional()
  @IsString()
  @MinLength(1)
  @MaxLength(64)
  name?: string;

  @IsOptional()
  @IsString()
  @MaxLength(200)
  description?: string;

  @IsOptional()
  @IsBoolean()
  privileged?: boolean;

  /** Parche de atributos extensibles del rol (oleada 22). */
  @IsOptional()
  @IsObject()
  attributes?: Record<string, unknown>;

  /** Activar o inactivar (equivale a `enabled`); si vienen los dos, manda `status`. */
  @IsOptional()
  @IsIn(["active", "disabled"])
  status?: "active" | "disabled";
}

export class SetRolePermissionsDto {
  @IsArray()
  @ArrayMaxSize(200)
  @Matches(PERMISSION_KEY, { each: true })
  permissions!: string[];
}

export class CreatePermissionDto {
  @Matches(PERMISSION_KEY)
  key!: string;

  @IsOptional()
  @IsString()
  @MaxLength(200)
  description?: string;
}

export class UpdatePermissionDto {
  @IsOptional()
  @IsString()
  @MaxLength(200)
  description?: string;

  /** Activar o inactivar (equivale a `enabled`); si vienen los dos, manda `status`. */
  @IsOptional()
  @IsIn(["active", "disabled"])
  status?: "active" | "disabled";
}

export class AssignRoleDto {
  @IsOptional()
  @IsISO8601()
  expiresAt?: string;
}

export class GrantPermissionDto {
  @Matches(PERMISSION_KEY)
  permission!: string;

  @IsOptional()
  @IsObject()
  conditions?: Record<string, unknown>;

  @IsOptional()
  @IsISO8601()
  expiresAt?: string;
}

const SOURCE_KINDS = [
  "internal",
  "oidc_federation",
  "ldap",
  "remote_verifier",
  "trusted_issuer",
] as const;

export const FEDERATED_MFA_POLICIES = ["trust_idp_amr", "require_local_mfa"] as const;

export const SOURCE_PRESETS = ["google", "apple"] as const;

export class CreateSourceDto {
  @IsIn(SOURCE_KINDS)
  kind!: (typeof SOURCE_KINDS)[number];

  /** Plantilla de proveedor (solo `oidc_federation`): completa issuer, endpoints y scopes. */
  @IsOptional()
  @IsIn(SOURCE_PRESETS)
  preset?: (typeof SOURCE_PRESETS)[number];

  @IsString()
  @MinLength(1)
  @MaxLength(64)
  name!: string;

  @IsOptional()
  @IsBoolean()
  enabled?: boolean;

  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(0)
  @Max(10_000)
  priority?: number;

  @IsOptional()
  @IsObject()
  config?: Record<string, unknown>;

  @IsOptional()
  @IsString()
  @MinLength(1)
  @MaxLength(512)
  secret?: string;

  /** Solo `oidc_federation`: confiar en el `amr` del IdP o exigir el segundo factor local. */
  @IsOptional()
  @IsIn(FEDERATED_MFA_POLICIES)
  federatedMfaPolicy?: (typeof FEDERATED_MFA_POLICIES)[number];
}

export class UpdateSourceDto {
  @IsOptional()
  @IsString()
  @MinLength(1)
  @MaxLength(64)
  name?: string;

  @IsOptional()
  @IsBoolean()
  enabled?: boolean;

  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(0)
  @Max(10_000)
  priority?: number;

  @IsOptional()
  @IsObject()
  config?: Record<string, unknown>;

  @IsOptional()
  @IsIn(FEDERATED_MFA_POLICIES)
  federatedMfaPolicy?: (typeof FEDERATED_MFA_POLICIES)[number];

  @IsOptional()
  @IsString()
  @MinLength(1)
  @MaxLength(512)
  secret?: string;

  @IsOptional()
  @IsBoolean()
  rotateSecret?: boolean;

  /** Activar o inactivar (equivale a `enabled`); si vienen los dos, manda `status`. */
  @IsOptional()
  @IsIn(["active", "disabled"])
  status?: "active" | "disabled";
}

export class CreateRuleDto {
  @IsIn(["allow", "deny"])
  effect!: "allow" | "deny";

  @IsIn(["email", "domain"])
  field!: "email" | "domain";

  @IsIn(["equals", "suffix", "glob", "regex"])
  operator!: "equals" | "suffix" | "glob" | "regex";

  @IsString()
  @MinLength(1)
  @MaxLength(256)
  pattern!: string;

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

export class UpdateRuleDto {
  @IsOptional()
  @IsIn(["allow", "deny"])
  effect?: "allow" | "deny";

  @IsOptional()
  @IsIn(["email", "domain"])
  field?: "email" | "domain";

  @IsOptional()
  @IsIn(["equals", "suffix", "glob", "regex"])
  operator?: "equals" | "suffix" | "glob" | "regex";

  @IsOptional()
  @IsString()
  @MinLength(1)
  @MaxLength(256)
  pattern?: string;

  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(0)
  @Max(10_000)
  priority?: number;

  @IsOptional()
  @IsBoolean()
  enabled?: boolean;

  /** Activar o inactivar (equivale a `enabled`); si vienen los dos, manda `status`. */
  @IsOptional()
  @IsIn(["active", "disabled"])
  status?: "active" | "disabled";
}

export class DecisionDto {
  @IsOptional()
  @IsString()
  @MaxLength(200)
  reason?: string;
}
