// API pública de @josepanz/guardian-client: auth saliente sobre `fetch`.
export { GuardianClient, createClient, materializeBody } from "./client.js";
export type { GuardianClientOptions, RequestBody, RequestOptions, RetryOptions } from "./client.js";
export { apiKey, basic, bearer, clientCredentials, composite, grs1, none } from "./strategies.js";
export type { ClientCredentialsOptions, Grs1Options } from "./strategies.js";
export type { AuthStrategy, FetchFn, OutgoingRequest } from "./types.js";
