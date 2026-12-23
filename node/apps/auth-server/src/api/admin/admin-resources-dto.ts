// DTO de la API de recursos (APIs) del integrador y su catálogo de permisos (oleada 18b). Validación
// de forma en el borde (whitelist + forbidNonWhitelisted); las reglas de negocio las valida el
// servicio y responden 422 con razones cerradas.
import { Type } from "class-transformer";
import {
  ArrayMaxSize,
  IsArray,
  IsIn,
  IsObject,
  IsOptional,
  IsString,
  MaxLength,
  MinLength,
  ValidateNested,
} from "class-validator";

export class PermissionDraftDto {
  @IsString()
  @MinLength(1)
  @MaxLength(200)
  key!: string;

  @IsOptional()
  @IsObject()
  description?: Record<string, unknown>;
}

export class CreateResourceDto {
  @IsString()
  @MinLength(1)
  @MaxLength(2048)
  identifier!: string;

  @IsString()
  @MinLength(1)
  @MaxLength(120)
  name!: string;

  @IsOptional()
  @IsString()
  @MaxLength(500)
  description?: string;

  @IsOptional()
  @IsArray()
  @ArrayMaxSize(200)
  @ValidateNested({ each: true })
  @Type(() => PermissionDraftDto)
  permissions?: PermissionDraftDto[];

  /** Atributos extensibles (oleada 22): solo claves declaradas por el tenant; `null` borra un campo. */
  @IsOptional()
  @IsObject()
  attributes?: Record<string, unknown>;
}

export class UpdateResourceDto {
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
  @IsIn(["active", "disabled"])
  status?: "active" | "disabled";

  /** Atributos extensibles (oleada 22): solo claves declaradas por el tenant; `null` borra un campo. */
  @IsOptional()
  @IsObject()
  attributes?: Record<string, unknown>;
}

export class AddResourcePermissionsDto {
  @IsArray()
  @ArrayMaxSize(200)
  @ValidateNested({ each: true })
  @Type(() => PermissionDraftDto)
  permissions!: PermissionDraftDto[];
}

export class UpdateResourcePermissionDto {
  /** `{ es?, en?, pt? }`; `{}` borra la descripción. */
  @IsObject()
  description!: Record<string, unknown>;
}

export class SetRoleResourcePermissionsDto {
  @IsArray()
  @ArrayMaxSize(200)
  @IsString({ each: true })
  @MaxLength(200, { each: true })
  permissions!: string[];
}
