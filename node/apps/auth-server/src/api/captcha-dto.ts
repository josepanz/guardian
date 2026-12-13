// DTO del captcha público (whitelist + forbidNonWhitelisted del pipe global).
import {
  IsDefined,
  IsIn,
  IsOptional,
  IsString,
  Matches,
  MaxLength,
  MinLength,
} from "class-validator";
import { ACTION_RE } from "../modules/captcha/captcha.types";

const ACTION = new RegExp(ACTION_RE);

export class IssueDto {
  @IsString()
  @MinLength(1)
  @MaxLength(128)
  sitekey!: string;

  /** Hostname de la página que muestra el captcha (se valida contra los del sitio). */
  @IsString()
  @MinLength(1)
  @MaxLength(253)
  host!: string;

  @IsOptional()
  @Matches(ACTION)
  action?: string;

  @IsOptional()
  @Matches(/^[a-z]{2}$/)
  locale?: string;

  /** Campo señuelo: un humano lo deja vacío. */
  @IsOptional()
  @IsString()
  @MaxLength(64)
  hp?: string;
}

export class SolveDto {
  @IsString()
  @MinLength(1)
  @MaxLength(128)
  sitekey!: string;

  @IsString()
  @MinLength(1)
  @MaxLength(4096)
  challenge!: string;

  @IsDefined()
  answer!: unknown;

  @IsOptional()
  @IsString()
  @MaxLength(64)
  hp?: string;
}

export class RedeemDto {
  @IsString()
  @MinLength(1)
  @MaxLength(128)
  sitekey!: string;

  @IsString()
  @MinLength(1)
  @MaxLength(4096)
  ticket!: string;
}

/** Compatible con Turnstile: form-urlencoded (o JSON) con `secret`, `response`, `remoteip`, `idempotency_key`. */
export class SiteverifyDto {
  @IsOptional()
  @IsString()
  @MaxLength(512)
  secret?: string;

  @IsOptional()
  @IsString()
  @MaxLength(4096)
  response?: string;

  @IsOptional()
  @IsString()
  @MaxLength(64)
  remoteip?: string;

  @IsOptional()
  @IsString()
  @MaxLength(256)
  idempotency_key?: string;
}

export class FrameQuery {
  @IsString()
  @MinLength(1)
  @MaxLength(128)
  sitekey!: string;

  /** Origen de la página que embebe el iframe; se valida contra los hostnames del sitio. */
  @IsString()
  @MaxLength(300)
  origin!: string;

  @IsOptional()
  @Matches(ACTION)
  action?: string;

  @IsOptional()
  @Matches(/^[a-z]{2}$/)
  locale?: string;

  /** Tokens de tema del widget (`theme`, `primary`, `radius`): cerrados y validados; el iframe los aplica por CSSOM. */
  @IsOptional()
  @IsIn(["light", "dark", "auto"])
  theme?: "light" | "dark" | "auto";

  /** `#RRGGBB` sin el `#`. */
  @IsOptional()
  @Matches(/^[0-9a-fA-F]{6}$/)
  primary?: string;

  @IsOptional()
  @Matches(/^(?:[0-9]|1[0-9]|2[0-4])$/)
  radius?: string;
}
