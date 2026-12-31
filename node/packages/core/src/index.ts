// API pública de @josepanz/guardian-core. Solo se exporta lo seguro de producción: las variantes
// con aleatoriedad inyectada (`*WithIv`, `*WithNonce`, `*WithRandomness`…) NO se reexportan.
export { GuardianError, NotImplementedError } from "./errors.js";
export {
  b62Encode,
  b62ToBigInt,
  b64uDecode,
  b64uEncode,
  crc32,
  ctEqual,
  lp,
  wipe,
} from "./bytes.js";
export { hkdfExpand, hkdfExtract, hmacSha256 } from "./hkdf.js";

export {
  KeyRing,
  PURPOSES,
  checkSegment,
  decVersion,
  gkdChild,
  gkdDelegate,
  gkdK,
  gkdPrk,
  gkdSk,
  versionPolicy,
} from "./gkd.js";
export type {
  KeyDeriver,
  MasterKeyMaterial,
  Purpose,
  VersionOperation,
  VersionState,
} from "./gkd.js";
export {
  EnvMasterKeyProvider,
  FileMasterKeyProvider,
  KmsMasterKeyProvider,
  Pkcs11MasterKeyProvider,
  keyRingFromProvider,
} from "./masterkey.js";
export type {
  EnvProviderOptions,
  FileProviderOptions,
  KmsProviderOptions,
  KmsUnwrapper,
  MasterKeyProvider,
} from "./masterkey.js";

export {
  DEFAULT_API_KEY_PREFIX,
  deriveApiKey,
  deriveApiKeySecret,
  generateApiKey,
  importedKeyLookup,
  parseApiKey,
  validateApiKey,
} from "./gak.js";
export type {
  ApiKeyDerivation,
  ApiKeyParts,
  ApiKeyRecord,
  ApiKeyRegistry,
  ApiKeyValidation,
  GenerateApiKeyOptions,
  GeneratedApiKey,
  ValidateApiKeyOptions,
} from "./gak.js";
export { LruTtlCache, MAX_POSITIVE_CACHE_SECONDS } from "./lru.js";
export { EmailNotAllowedError, EmailRulesClient } from "./email-rules.js";
export type {
  EmailRulesClientOptions,
  EmailRulesDecision,
  EmailRulesFailMode,
  EmailRulesLogEvent,
  EmailRulesMatchedBy,
  EmailRulesMode,
  EmailRulesReason,
  EmailRulesRequest,
  EmailRulesSource,
} from "./email-rules.js";

export {
  DEFAULT_SKEW_SECONDS,
  apiKeySigningKey,
  canonicalPath,
  canonicalQuery,
  canonicalRequest,
  isGrsScheme,
  parseAuthorization,
  parseGrsCanonical,
  signRequest,
  verifyCanonicalSignature,
  verifyRequest,
  verifyRequestSignature,
  webhookSigningKey,
} from "./grs.js";
export type {
  CanonicalParts,
  GrsKeyResolver,
  GrsRequest,
  GrsScheme,
  GrsSignKey,
  GrsVerifyKey,
  ParsedAuthorization,
  SignRequestOptions,
  SignedRequest,
  VerifiedRequest,
  VerifyAndConsumeOptions,
  VerifyCanonicalOptions,
  VerifyRequestOptions,
} from "./grs.js";
export {
  MAX_VERIFY_CACHE_TTL_SECONDS,
  checkVerifyRequest,
  verifyCacheKey,
  verifyCacheTtl,
} from "./credential-verify.js";
export type { VerifyCredentialRequest, VerifyCredentialResult } from "./credential-verify.js";
export {
  REMOTE_VERIFIER_NONCE_HEADER,
  REMOTE_VERIFIER_REQUEST_KID,
  REMOTE_VERIFIER_RESPONSE_KID,
  remoteVerifierKey,
  signRemoteVerifierRequest,
  signRemoteVerifierResponse,
  verifyRemoteVerifierRequest,
  verifyRemoteVerifierResponse,
} from "./remote-verifier.js";
export type {
  RemoteVerifierCall,
  RemoteVerifierDirection,
  SignRemoteVerifierRequestOptions,
  SignRemoteVerifierResponseOptions,
  SignedRemoteVerifierResponse,
  VerifyRemoteVerifierRequestOptions,
  VerifyRemoteVerifierResponseOptions,
} from "./remote-verifier.js";
export { MemoryWebhookEventStore, verifyWebhook } from "./webhook.js";
export type {
  VerifiedWebhook,
  VerifyWebhookOptions,
  WebhookEvent,
  WebhookEventStore,
} from "./webhook.js";
export { MemoryNonceStore, RedisNonceStore } from "./nonce-store.js";
export type { NonceStore, RedisLike } from "./nonce-store.js";
export {
  ed25519PrivateKeyFromSeed,
  ed25519PublicKeyFromRaw,
  p256PrivateKeyFromScalar,
  p256PublicKeyFromXY,
} from "./asym.js";

export { decrypt, encrypt, reencrypt } from "./gee.js";
export type { DecryptOptions, EncryptOptions } from "./gee.js";

export {
  MemoryRedemptionStore,
  ipHash,
  ipHashForIat,
  issueCaptchaToken,
  redeemCaptchaToken,
  verifyCaptchaToken,
} from "./gct.js";
export type { CaptchaPayload, RedemptionStore, VerifyCaptchaOptions } from "./gct.js";

export { WrappedKey, checkUse, jwkThumbprint, kcv, unwrapKey, verifyKcv, wrapKey } from "./gkb.js";
export type {
  GkbAlg,
  GkbExportability,
  GkbHeader,
  GkbMode,
  GkbOperation,
  GkbUsage,
  UseContext,
} from "./gkb.js";
export { MemoryAuditSink, NULL_AUDIT } from "./audit.js";
export {
  AUDIT_CHAIN_GENESIS,
  AUDIT_OUTCOMES,
  auditChainHash,
  verifyAuditChain,
} from "./audit-chain.js";
export type {
  AuditChainEvent,
  AuditChainV2,
  AuditDetailValue,
  AuditOutcome,
  SealedAuditEvent,
  VerifyChainOptions,
} from "./audit-chain.js";
export type { AuditAction, AuditEvent, AuditSink } from "./audit.js";

export { combineShares, parseShare, splitSecret, xorCombine, xorSplit } from "./sss.js";
export type { Component, Share } from "./sss.js";

export {
  OTP_MAX_ATTEMPTS,
  OTP_RESEND_COOLDOWN_SECONDS,
  OTP_TTL_SECONDS,
  checkOtp,
  checkResendAllowed,
  generateOtpCode,
  generateRecoveryCode,
  generateRecoveryCodes,
  hashRecoveryCode,
  hotp,
  normalizeRecoveryCode,
  otpHash,
  totp,
  validateTotp,
  verifyRecoveryCode,
} from "./otp.js";
export type { OtpChallengeState } from "./otp.js";
export {
  LEGACY_LIMITS,
  LegacyVerifyBusyError,
  LegacyVerifyGate,
  configureLegacyVerification,
  isAcceptedImportHash,
  legacyHashFormat,
  legacyVerifyGate,
} from "./legacy-password.js";
export type { LegacyHashFormat, LegacyVerifyGateOptions } from "./legacy-password.js";
export {
  PasswordVerifier,
  breachLookupKey,
  hashPassword,
  needsRehash,
  verifyPassword,
  verifyPasswordOutcome,
} from "./password.js";
export type { VerifyOutcome } from "./password.js";

export {
  MemoryRefreshStore,
  checkRefreshTokenFormat,
  generateRefreshToken,
  refreshTokenHash,
  rotateRefreshToken,
} from "./refresh.js";
export type { RefreshRecord, RefreshStore, RotateOptions } from "./refresh.js";
export { checkOrigin, issueCsrfToken, verifyCsrfToken } from "./csrf.js";
export { assertOriginAllowlist, corsHeaders, serializeCookie } from "./cookies.js";
export { BffSession } from "./bff.js";
export type { BffOptions, BffRequest, BffResponse, BffTokens } from "./bff.js";
export {
  ACCESS_TOKEN_TYP,
  createRemoteJwksVerifier,
  signAccessToken,
  verifyAccessTokenStrict,
} from "./jwt.js";
export type {
  PublicJwk,
  RemoteJwksOptions,
  SignAccessTokenOptions,
  VerifiedAccessToken,
  VerifyAccessTokenOptions,
} from "./jwt.js";

export { createRemoteProfileVerifier, jwksVerifyKeys, verifyTokenProfile } from "./jwt-profile.js";
export type {
  ProfileJwk,
  RemoteProfileOptions,
  VerifiedProfileToken,
  VerifyProfileTokenOptions,
} from "./jwt-profile.js";
export { detectNativePq } from "./pq-backend.js";
export type { NativePqSupport } from "./pq-backend.js";
export {
  JWS_ALGS,
  KEM_IDS,
  PQ_PROFILES,
  PROFILE_REGISTRY,
  isPqProfile,
  profileSpec,
  resolveProfile,
  validatePolicy,
} from "./pq-profiles.js";
export type { JwsAlg, KemId, PqPolicy, PqProfile, ProfileSpec } from "./pq-profiles.js";
export { mlkemDecaps, mlkemEncaps, mlkemKeygen } from "./mlkem.js";
export type { MlKemParam } from "./mlkem.js";
export { xwingDecapsulate, xwingEncapsulate, xwingPublicKey } from "./xwing.js";
export {
  allowedKemIds,
  gheGenerateKeyPair,
  gheKemId,
  gheOpen,
  ghePublicKey,
  gheSeal,
} from "./ghe.js";
export type { GheOpenOptions, GheSealOptions, KemKeyPair } from "./ghe.js";
export {
  MLDSA65_PUBLIC_KEY_LEN,
  MLDSA65_SEED_LEN,
  MLDSA65_SIGNATURE_LEN,
  akpJwkFromSeed,
  akpThumbprint,
  importAkpJwk,
  mldsa65GenerateSeed,
  mldsa65KeyPairFromSeed,
  mldsa65Sign,
  mldsa65Verify,
} from "./mldsa.js";
export type { AkpJwk, ImportedAkp, MlDsaKeyPair } from "./mldsa.js";
export { slhdsa128sKeygen, slhdsa128sSign, slhdsa128sVerify } from "./slhdsa.js";
export { signJwsCompact, signJwsCompactPqs, signJwsJson, verifyJws } from "./jws-hybrid.js";
export type {
  EsSigner,
  JwsVerifyKey,
  PqSigner,
  VerifiedJws,
  VerifyJwsOptions,
} from "./jws-hybrid.js";
export {
  CLIENT_SECRET_PREFIX,
  clientSecretHash,
  clientSecretMatches,
  generateClientSecret,
  isClientSecretFormat,
  isValidPkceChallenge,
  pkceS256Challenge,
  pkceS256Verify,
  randomToken,
  randomUuid,
  sha256B64u,
  signJwt,
  verifyJwtWithJwks,
} from "./oauth.js";
export type { SignJwtOptions, VerifiedJwt, VerifyJwtOptions } from "./oauth.js";
export { POW_MAX_BITS, powLeadingZeroBits, randomIntBelow, verifyPow } from "./pow.js";
export { DPOP_TYP, createDpopSigner, verifyDpopProof } from "./dpop.js";
export type {
  CreateDpopSignerOptions,
  DpopProofInput,
  DpopSigner,
  VerifiedDpop,
  VerifyDpopOptions,
} from "./dpop.js";

export * from "./access/index.js";
