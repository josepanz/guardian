// API pública de @josepanz/guardian-client: auth saliente sobre `fetch`.
export { GuardianClient, createClient, materializeBody } from "./client.js";
export type { GuardianClientOptions, RequestBody, RequestOptions, RetryOptions } from "./client.js";
export { apiKey, basic, bearer, clientCredentials, composite, grs1, none } from "./strategies.js";
export {
  APP_ATTESTATION_GRANT,
  appAttestation,
  requestAppAttestationChallenge,
  requestAppAttestationToken,
} from "./app-attestation.js";
export type {
  AppAttestationChallenge,
  AppAttestationOptions,
  AppAttestationProof,
  AppAttestationToken,
} from "./app-attestation.js";
export { createDpopSigner } from "@josepanz/guardian-core";
export type { CreateDpopSignerOptions, DpopProofInput, DpopSigner } from "@josepanz/guardian-core";
export type { ClientCredentialsOptions, Grs1Options } from "./strategies.js";
export type { AuthStrategy, FetchFn, OutgoingRequest } from "./types.js";
export { createEmailRulesClient } from "./email-rules.js";
export type { CreateEmailRulesClientOptions } from "./email-rules.js";
export { EmailNotAllowedError, EmailRulesClient } from "@josepanz/guardian-core";
export type {
  EmailRulesClientOptions,
  EmailRulesDecision,
  EmailRulesFailMode,
  EmailRulesLogEvent,
  EmailRulesMatchedBy,
  EmailRulesMode,
  EmailRulesReason,
} from "@josepanz/guardian-core";
