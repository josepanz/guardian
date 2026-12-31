// DTO del captcha público (whitelist + forbidNonWhitelisted del pipe global).
import { Transform, Type } from "class-transformer";
import {
  IsBoolean,
  IsDefined,
  IsIn,
  IsInt,
  IsOptional,
  IsString,
  Matches,
  Max,
  MaxLength,
  Min,
  MinLength,
  ValidateNested,
} from "class-validator";
import { ACTION_RE, CDATA_RE } from "../modules/captcha/captcha.types";

const ACTION = new RegExp(ACTION_RE);

/**
 * Idioma base de una etiqueta `xx-YY` / `xx_YY` (widgets anteriores mandaban el locale tal cual:
 * `es-PY` -> `es`). Lo que no tiene esa forma pasa sin tocar y lo rechaza `@Matches`.
 */
const toBaseLocale = ({ value }: { value: unknown }): unknown => {
  if (typeof value !== "string") return value;
  const m = /^([A-Za-z]{2})(?:[-_][A-Za-z0-9]{1,8}){0,3}$/.exec(value);
  return m?.[1] === undefined ? value : m[1].toLowerCase();
};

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

  /** Idioma base de dos letras; `es-PY` / `es_PY` se normalizan a `es`. */
  @IsOptional()
  @Transform(toBaseLocale)
  @Matches(/^[a-z]{2}$/)
  locale?: string;

  /** Campo señuelo: un humano lo deja vacío. */
  @IsOptional()
  @IsString()
  @MaxLength(64)
  hp?: string;

  /** Dato del integrador: se firma en el token y `siteverify` lo devuelve. */
  @IsOptional()
  @Matches(CDATA_RE)
  cdata?: string;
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

/**
 * Señales de interacción que informa el widget al canjear. Son del cliente: se validan por rango y
 * solo suman al riesgo (el servidor no les cree para el timing).
 */
export class InteractionSignalsDto {
  /** El click vino de un evento de confianza (`isTrusted`). */
  @IsOptional()
  @IsBoolean()
  interacted?: boolean;

  @IsOptional()
  @IsInt()
  @Min(0)
  @Max(600_000)
  clickDelayMs?: number;

  @IsOptional()
  @IsInt()
  @Min(0)
  @Max(10_000)
  pointerMoves?: number;

  @IsOptional()
  @IsBoolean()
  webdriver?: boolean;

  @IsOptional()
  @IsInt()
  @Min(0)
  @Max(600_000)
  solveMs?: number;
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

  @IsOptional()
  @ValidateNested()
  @Type(() => InteractionSignalsDto)
  signals?: InteractionSignalsDto;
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

  /** User-Agent del cliente final (se recorta a 512 al guardarlo). */
  @IsOptional()
  @IsString()
  @MaxLength(2048)
  remoteua?: string;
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

  /** Idioma base de dos letras; `es-PY` / `es_PY` se normalizan a `es`. */
  @IsOptional()
  @Transform(toBaseLocale)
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

  /** Modo de UI del widget; sin él rige `widget.mode` del sitio. */
  @IsOptional()
  @IsIn(["managed", "non_interactive", "invisible"])
  mode?: "managed" | "non_interactive" | "invisible";

  @IsOptional()
  @IsIn(["render", "execute"])
  execution?: "render" | "execute";

  @IsOptional()
  @IsIn(["normal", "compact", "flexible"])
  size?: "normal" | "compact" | "flexible";

  @IsOptional()
  @Matches(CDATA_RE)
  cdata?: string;
}
