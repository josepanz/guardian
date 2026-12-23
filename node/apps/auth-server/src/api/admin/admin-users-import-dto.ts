// DTO de la importación masiva de usuarios (oleada 20a). La forma se valida en el borde (whitelist +
// forbidNonWhitelisted); lo que depende del negocio (hash aceptado, roles, duplicados) lo resuelve el
// servicio fila por fila y lo devuelve como `rejected[{ index, reason }]` con códigos cerrados.
import { Transform, Type } from "class-transformer";
import {
  ArrayMaxSize,
  IsArray,
  IsBoolean,
  IsObject,
  IsOptional,
  IsString,
  MaxLength,
  MinLength,
  ValidateNested,
} from "class-validator";

export const IMPORT_MAX_ROWS = 1000;

const trim = ({ value }: { value: unknown }): unknown =>
  typeof value === "string" ? value.trim() : value;

export class ImportUserRowDto {
  /** Identificador de origen. Si no hay `email` y parece un correo, se usa como correo. */
  @Transform(trim)
  @IsString()
  @MinLength(1)
  @MaxLength(254)
  username!: string;

  @IsOptional()
  @Transform(trim)
  @IsString()
  @MaxLength(254)
  email?: string;

  @IsOptional()
  @IsString()
  @MaxLength(100)
  name?: string;

  @IsOptional()
  @Transform(trim)
  @IsString()
  @MaxLength(32)
  phone?: string;

  /** Hash heredado (bcrypt, PBKDF2 o scrypt en PHC, o Argon2id). Nunca se registra ni se devuelve. */
  @IsOptional()
  @IsString()
  @MaxLength(1024)
  passwordHash?: string;

  @IsOptional()
  @IsBoolean()
  emailVerified?: boolean;

  /** Nombres de roles del tenant (no privilegiados). */
  @IsOptional()
  @IsArray()
  @ArrayMaxSize(10)
  @IsString({ each: true })
  @MaxLength(64, { each: true })
  roles?: string[];

  /** Atributos extensibles de la persona (solo claves declaradas por el tenant). */
  @IsOptional()
  @IsObject()
  attributes?: Record<string, unknown>;
}

export class ImportUsersDto {
  @IsArray()
  @ArrayMaxSize(IMPORT_MAX_ROWS)
  @ValidateNested({ each: true })
  @Type(() => ImportUserRowDto)
  users!: ImportUserRowDto[];

  @IsOptional()
  @IsBoolean()
  dryRun?: boolean;
}
