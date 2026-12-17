// DTO de la administración de reglas de email (oleada 15a). Patrón: forma en el borde con
// class-validator (whitelist + forbidNonWhitelisted); las reglas de negocio (patrón, RE2, vigencia)
// las valida el servicio y responde 422 con códigos cerrados.
import { Transform, Type } from "class-transformer";
import {
  ArrayMaxSize,
  ArrayUnique,
  IsArray,
  IsBoolean,
  IsIn,
  IsInt,
  IsISO8601,
  IsOptional,
  IsString,
  Matches,
  Max,
  MaxLength,
  Min,
  MinLength,
  ValidateNested,
} from "class-validator";
import { IncludeDeletedQuery } from "./admin-dto";

const TARGETS = ["domain", "email"] as const;
const OPERATORS = ["equals", "not_equals", "suffix", "glob", "regex"] as const;
const EFFECTS = ["allow", "deny"] as const;
const MODES = ["allowlist", "denylist"] as const;
const ALIAS_POLICIES = ["deny", "allow"] as const;
const FLOW_MODES = ["off", "shadow", "enforce"] as const;
const CODE = /^[a-z0-9]+(-[a-z0-9]+)*$/;

const toBool = ({ value }: { value: unknown }): unknown =>
  value === "true" ? true : value === "false" ? false : value;

export class CreateEmailRulesetDto {
  @IsString()
  @MaxLength(64)
  @Matches(CODE)
  code!: string;

  @IsString()
  @MinLength(1)
  @MaxLength(120)
  name!: string;

  @IsOptional()
  @IsString()
  @MaxLength(500)
  description?: string;

  @IsOptional()
  @IsIn(MODES)
  mode?: (typeof MODES)[number];

  /** Default `allow` (no cambia el comportamiento); lo recomendado para altas es `deny`. */
  @IsOptional()
  @IsIn(ALIAS_POLICIES)
  aliasPolicy?: (typeof ALIAS_POLICIES)[number];

  /** clientIds de API Clients del tenant que pueden evaluar el ruleset (máx 20); vacío = todos. */
  @IsOptional()
  @IsArray()
  @ArrayMaxSize(20)
  @ArrayUnique()
  @IsString({ each: true })
  @MaxLength(128, { each: true })
  ownerClients?: string[];
}

export class UpdateEmailRulesetDto {
  @IsOptional()
  @IsString()
  @MinLength(1)
  @MaxLength(120)
  name?: string;

  @IsOptional()
  @IsString()
  @MaxLength(500)
  description?: string;

  @IsOptional()
  @IsIn(["active", "suspended"])
  status?: "active" | "suspended";

  @IsOptional()
  @IsIn(MODES)
  mode?: (typeof MODES)[number];

  @IsOptional()
  @IsBoolean()
  invertEffects?: boolean;

  @IsOptional()
  @IsIn(ALIAS_POLICIES)
  aliasPolicy?: (typeof ALIAS_POLICIES)[number];

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(20)
  @ArrayUnique()
  @IsString({ each: true })
  @MaxLength(128, { each: true })
  ownerClients?: string[];
}

export class CopyEmailRulesetDto {
  @IsString()
  @MaxLength(64)
  @Matches(CODE)
  code!: string;

  @IsString()
  @MinLength(1)
  @MaxLength(120)
  name!: string;

  @IsOptional()
  @IsIn(MODES)
  mode?: (typeof MODES)[number];
}

export class EmailRulesetListQuery extends IncludeDeletedQuery {
  @IsOptional()
  @IsString()
  @MaxLength(120)
  q?: string;

  @IsOptional()
  @IsIn(["active", "suspended"])
  status?: "active" | "suspended";

  @IsOptional()
  @IsIn(MODES)
  mode?: (typeof MODES)[number];
}

export class EmailRuleDto {
  @IsIn(TARGETS)
  target!: (typeof TARGETS)[number];

  @IsIn(OPERATORS)
  operator!: (typeof OPERATORS)[number];

  @IsString()
  @MinLength(1)
  @MaxLength(256)
  pattern!: string;

  @IsIn(EFFECTS)
  effect!: (typeof EFFECTS)[number];

  @IsOptional()
  @IsBoolean()
  caseSensitive?: boolean;

  @IsOptional()
  @IsBoolean()
  matchSubdomains?: boolean;

  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(0)
  @Max(100_000)
  priority?: number;

  @IsOptional()
  @IsISO8601({ strict: true })
  validFrom?: string | null;

  @IsOptional()
  @IsISO8601({ strict: true })
  validUntil?: string | null;

  @IsOptional()
  @IsBoolean()
  active?: boolean;

  @IsOptional()
  @IsString()
  @MaxLength(500)
  description?: string | null;

  /** Motivo de la regla (por qué existe), hasta 255. */
  @IsOptional()
  @IsString()
  @MaxLength(255)
  reason?: string | null;
}

export class UpdateEmailRuleDto {
  @IsOptional()
  @IsIn(TARGETS)
  target?: (typeof TARGETS)[number];

  @IsOptional()
  @IsIn(OPERATORS)
  operator?: (typeof OPERATORS)[number];

  @IsOptional()
  @IsString()
  @MinLength(1)
  @MaxLength(256)
  pattern?: string;

  @IsOptional()
  @IsIn(EFFECTS)
  effect?: (typeof EFFECTS)[number];

  @IsOptional()
  @IsBoolean()
  caseSensitive?: boolean;

  @IsOptional()
  @IsBoolean()
  matchSubdomains?: boolean;

  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(0)
  @Max(100_000)
  priority?: number;

  @IsOptional()
  @IsISO8601({ strict: true })
  validFrom?: string | null;

  @IsOptional()
  @IsISO8601({ strict: true })
  validUntil?: string | null;

  @IsOptional()
  @IsBoolean()
  active?: boolean;

  @IsOptional()
  @IsString()
  @MaxLength(500)
  description?: string | null;

  /** Motivo de la regla (por qué existe), hasta 255. */
  @IsOptional()
  @IsString()
  @MaxLength(255)
  reason?: string | null;
}

export class EmailRuleListQuery extends IncludeDeletedQuery {
  @IsOptional()
  @IsString()
  @MaxLength(120)
  q?: string;

  @IsOptional()
  @IsIn(EFFECTS)
  effect?: (typeof EFFECTS)[number];

  @IsOptional()
  @IsIn(TARGETS)
  target?: (typeof TARGETS)[number];

  @IsOptional()
  @IsIn(OPERATORS)
  operator?: (typeof OPERATORS)[number];

  @IsOptional()
  @Transform(toBool)
  @IsBoolean()
  active?: boolean;
}

export class TestEmailDto {
  @IsString()
  @MaxLength(512)
  email!: string;

  @IsOptional()
  @ValidateNested()
  @Type(() => EmailRuleDto)
  draftRule?: EmailRuleDto;
}

export class ImportEmailRulesDto {
  /** CSV en texto (hasta 1 MiB; el límite de cuerpo del servidor, `BODY_LIMIT_BYTES`, debe permitirlo). */
  @IsOptional()
  @IsString()
  @MaxLength(1_048_576)
  csv?: string;

  /** `code` de otro ruleset del tenant, del que se copian las reglas vivas. */
  @IsOptional()
  @IsString()
  @MaxLength(64)
  fromRuleset?: string;

  @IsOptional()
  @IsBoolean()
  dryRun?: boolean;
}

export class EvaluateEmailDto {
  @IsString()
  @MaxLength(64)
  @Matches(CODE)
  ruleset!: string;

  @IsString()
  @MaxLength(512)
  email!: string;
}

export class EmailFlowDto {
  @IsString()
  @MaxLength(64)
  @Matches(CODE)
  ruleset!: string;

  @IsIn(FLOW_MODES)
  mode!: (typeof FLOW_MODES)[number];
}

/** Uso de las reglas de email en los flujos propios (`Tenant.settings.emailRules`). */
export class EmailRulesFlowsDto {
  @IsOptional()
  @ValidateNested()
  @Type(() => EmailFlowDto)
  register?: EmailFlowDto;

  @IsOptional()
  @ValidateNested()
  @Type(() => EmailFlowDto)
  adminCreate?: EmailFlowDto;
}
