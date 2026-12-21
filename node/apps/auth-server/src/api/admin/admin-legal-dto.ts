// DTO de la API de documentos legales (oleada 19d). Forma en el borde (whitelist +
// forbidNonWhitelisted); el catálogo de tipos y el contenido (https, largos, idiomas) los valida el
// servicio con razones cerradas (422).
import {
  IsBoolean,
  IsIn,
  IsISO8601,
  IsObject,
  IsOptional,
  IsString,
  MaxLength,
} from "class-validator";
import { LEGAL_TYPES } from "../../modules/legal/legal-rules";

export class PublishLegalDto {
  @IsString()
  @IsIn(LEGAL_TYPES)
  type!: string;

  /** `true` por defecto: bloqueante. `false` = informativo. */
  @IsOptional()
  @IsBoolean()
  required?: boolean;

  /** Inicio de la vigencia (ISO 8601); por defecto, ahora. */
  @IsOptional()
  @IsISO8601()
  @MaxLength(40)
  effectiveFrom?: string;

  /** `{ es?, en?, pt? }` con `{ url?, text? }` por idioma. */
  @IsObject()
  content!: Record<string, unknown>;
}
