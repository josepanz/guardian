// Query de los endpoints de validadores remotos (whitelist + forbidNonWhitelisted del pipe global).
import { Type } from "class-transformer";
import { IsInt, IsOptional, IsString, Matches, Max, MaxLength, Min } from "class-validator";

export class CredentialStatusQuery {
  @IsOptional()
  @Matches(/^[A-Za-z0-9._~-]{1,64}$/)
  kid?: string;

  @IsOptional()
  @IsString()
  @MaxLength(128)
  clientId?: string;
}

export class CredentialFeedQuery {
  /** Devuelve los eventos con `seq` mayor. */
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(0)
  since?: number;

  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  @Max(500)
  limit?: number;
}
