// API pública de @josepanz/guardian-express. Los subpaths `/captcha`, `/mfa` y `/passport` no se
// importan desde acá (peers opcionales).
export { createGuardian, type Alternative, type Guardian } from "./guardian.js";
export { currentPrincipal, getPrincipal, setPrincipal } from "./principal.js";
export { deny } from "./respond.js";
export {
  GuardianPipeline,
  RevocationFeed,
  apiKeyCredential,
  basicCredential,
  defineCredential,
  grsCredential,
  grsRawBodyMiddleware,
  introspectionCredential,
  jwtCredential,
  rawBodySaver,
} from "@josepanz/guardian-core";
export type { Principal, RegisteredCredential } from "@josepanz/guardian-core";
