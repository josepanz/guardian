// Desafío del grant de atestación de app (`/v1/native/attestation/challenge`). Capa `api`: solo HTTP.
// Sin cookies ni sesión; el token se canjea en `POST /oauth2/token`.
import { Body, Controller, HttpCode, Post, Req } from "@nestjs/common";
import { IsString, MaxLength, MinLength } from "class-validator";
import type { Request } from "express";
import { Public } from "../common/decorators/public.decorator";
import { AppAttestationChallengeIssuer } from "../modules/grants/app-attestation-challenge.issuer";

export class AttestationChallengeDto {
  @IsString()
  @MinLength(1)
  @MaxLength(255)
  client_id!: string;
}

@Public()
@Controller("v1/native/attestation")
export class NativeAttestationController {
  constructor(private readonly challenges: AppAttestationChallengeIssuer) {}

  @Post("challenge")
  @HttpCode(200)
  challenge(@Req() req: Request, @Body() dto: AttestationChallengeDto): Promise<unknown> {
    return this.challenges.issue(dto.client_id, req.ip);
  }
}
