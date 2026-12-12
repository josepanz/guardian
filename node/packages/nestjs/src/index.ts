// API pública de @josepanz/guardian-nestjs. Los subpaths `/captcha`, `/mfa`, `/passport` y `/bff` NO se
// importan desde acá: sus peers son opcionales.
export * from "./decorators.js";
export { GuardianGuard, toHttpException } from "./guardian.guard.js";
export {
  GuardianModule,
  type GuardianModuleAsyncOptions,
  type GuardianModuleOptions,
} from "./guardian.module.js";
export { GUARDIAN_PIPELINE } from "./tokens.js";
// Credenciales del core, para armar `credentials` sin otra dependencia.
export {
  GuardianPipeline,
  RemoteCredentialClient,
  RevocationFeed,
  apiKeyCredential,
  basicCredential,
  defineCredential,
  grsCredential,
  grsRawBodyMiddleware,
  introspectionCredential,
  jwtCredential,
  rawBodySaver,
  remoteApiKeyCredential,
  remoteBasicCredential,
  remoteGrsCredential,
} from "@josepanz/guardian-core";
export type {
  ConfirmationOptions,
  Principal,
  RegisteredCredential,
  RemoteCredentialOptions,
} from "@josepanz/guardian-core";
