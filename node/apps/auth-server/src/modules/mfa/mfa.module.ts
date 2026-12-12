// Módulo MFA (oleada 8): factores, política y orquestador. `MfaGate` lo implementa `MfaService`.
import { Module } from "@nestjs/common";
import { MfaGate } from "../identity/identity-source";
import { MfaService } from "./mfa.service";
import { OtpService } from "./otp.service";
import { RecoveryService } from "./recovery.service";
import { SecretBoxService } from "./secret-box.service";
import { TotpService } from "./totp.service";
import { WebAuthnService } from "./webauthn.service";

@Module({
  providers: [
    SecretBoxService,
    TotpService,
    OtpService,
    RecoveryService,
    WebAuthnService,
    MfaService,
    { provide: MfaGate, useExisting: MfaService },
  ],
  exports: [MfaService, MfaGate, WebAuthnService, RecoveryService, TotpService, OtpService],
})
export class MfaModule {}
