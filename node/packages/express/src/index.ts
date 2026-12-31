// API pública de @josepanz/guardian-express. Los subpaths `/captcha`, `/mfa`, `/passport` y `/bff` no se
// importan desde acá (peers opcionales).
export {
  createGuardian,
  type Alternative,
  type Guardian,
  type GuardianOptions,
  type RouteOptions,
} from "./guardian.js";
export { currentPrincipal, getPrincipal, setPrincipal } from "./principal.js";
export { deny } from "./respond.js";
export { emailRules, type EmailRulesMiddlewareOptions } from "./email-rules.js";
export { EmailNotAllowedError, EmailRulesClient } from "@josepanz/guardian-core";
export type {
  EmailRulesClientOptions,
  EmailRulesDecision,
  EmailRulesMatchedBy,
  EmailRulesReason,
} from "@josepanz/guardian-core";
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
export {
  parseAllowedClients,
  parseGuardianMode,
  type GuardianLog,
  type GuardianLogEvent,
  type GuardianMode,
} from "@josepanz/guardian-core";
export {
  ATTRIBUTES_CLAIM,
  attributeAs,
  principalAttestation,
  principalAttributes,
  type AttributeValue,
  type PrincipalAttestation,
  type PrincipalAttributes,
} from "@josepanz/guardian-core";
export type {
  ConfirmationOptions,
  Principal,
  RegisteredCredential,
  RemoteCredentialOptions,
} from "@josepanz/guardian-core";
