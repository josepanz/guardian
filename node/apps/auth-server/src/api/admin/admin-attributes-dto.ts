// DTO de la API de definiciones de atributos extensibles (oleada 22). Forma en el borde (whitelist +
// forbidNonWhitelisted); las reglas de negocio (clave, tipo, límites, claims) las valida el servicio
// con razones cerradas (422 `ATTRIBUTE_INVALID`).
import {
  IsArray,
  IsBoolean,
  IsIn,
  IsInt,
  IsNumber,
  IsObject,
  IsOptional,
  IsString,
  Max,
  MaxLength,
  Min,
  ArrayMaxSize,
} from "class-validator";
import {
  ATTRIBUTE_ENTITIES,
  ATTRIBUTE_TYPES,
  EDITABLE_BY,
} from "../../modules/attributes/attribute-rules";
import { IncludeDeletedQuery } from "./admin-dto";

export class AttributeDefinitionsQuery extends IncludeDeletedQuery {
  @IsOptional()
  @IsString()
  @IsIn(ATTRIBUTE_ENTITIES)
  entity?: string;
}

class AttributeDefinitionFields {
  /** `{ es, en, pt }`: etiqueta que ve la persona usuaria. */
  @IsObject()
  label!: Record<string, unknown>;

  @IsOptional()
  @IsBoolean()
  required?: boolean;

  /** Valor por defecto (debe cumplir el tipo); `null` lo quita al editar. */
  @IsOptional()
  defaultValue?: unknown;

  @IsOptional()
  @IsInt()
  maxLength?: number | null;

  @IsOptional()
  @IsNumber()
  min?: number | null;

  @IsOptional()
  @IsNumber()
  max?: number | null;

  @IsOptional()
  @IsString()
  @MaxLength(256)
  pattern?: string | null;

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(60)
  @IsString({ each: true })
  options?: string[];

  @IsOptional()
  @IsIn(EDITABLE_BY)
  editableBy?: string;

  @IsOptional()
  @IsBoolean()
  pii?: boolean;

  /** `{ name, scope }` o `null`. */
  @IsOptional()
  @IsObject()
  claim?: { name: string; scope: string } | null;

  @IsOptional()
  @IsInt()
  @Min(0)
  @Max(10_000)
  position?: number;
}

export class CreateAttributeDefinitionDto extends AttributeDefinitionFields {
  @IsString()
  @IsIn(ATTRIBUTE_ENTITIES)
  entity!: string;

  @IsString()
  @MaxLength(64)
  key!: string;

  @IsString()
  @IsIn(ATTRIBUTE_TYPES)
  type!: string;
}

/** `entity`, `key` y `type` son inmutables: no se aceptan al editar. */
export class UpdateAttributeDefinitionDto {
  @IsOptional()
  @IsObject()
  label?: Record<string, unknown>;

  @IsOptional()
  @IsBoolean()
  required?: boolean;

  @IsOptional()
  defaultValue?: unknown;

  @IsOptional()
  @IsInt()
  maxLength?: number | null;

  @IsOptional()
  @IsNumber()
  min?: number | null;

  @IsOptional()
  @IsNumber()
  max?: number | null;

  @IsOptional()
  @IsString()
  @MaxLength(256)
  pattern?: string | null;

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(60)
  @IsString({ each: true })
  options?: string[];

  @IsOptional()
  @IsIn(EDITABLE_BY)
  editableBy?: string;

  @IsOptional()
  @IsBoolean()
  pii?: boolean;

  @IsOptional()
  @IsObject()
  claim?: { name: string; scope: string } | null;

  @IsOptional()
  @IsInt()
  @Min(0)
  @Max(10_000)
  position?: number;
}
