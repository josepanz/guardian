// Implementación provisoria de `MfaGate`. TODO(oleada 8): reemplazar por la política MFA real
// (por tenant y rol: TOTP, OTP, WebAuthn, recuperación, step-up con acr/amr, RFC 9470).
import { Injectable } from "@nestjs/common";
import { MfaGate } from "./identity-source";

@Injectable()
export class NoMfaGate extends MfaGate {
  isRequired(): Promise<boolean> {
    return Promise.resolve(false);
  }
}
