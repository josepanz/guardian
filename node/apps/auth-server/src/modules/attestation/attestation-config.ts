// Configuración de atestación de app por cliente OAuth nativo (`Client.attestation`, oleada 20c).
// Patrón: value object parseado de un JSON de la base (no confiable: lo inválido se ignora y cae a
// `off`, nunca a "enforce con datos a medias") y validador estricto para la API de administración.
// Documento: `{ mode, android?: { packageName, certSha256[], requireDeviceIntegrity,
// requirePlayRecognized }, ios?: { teamId, bundleId, environment } }`.
export type AttestMode = "off" | "shadow" | "enforce";
export type DeviceIntegrity = "basic" | "device" | "strong";

export interface AndroidAttestConfig {
  readonly packageName: string;
  /** Huellas SHA-256 del certificado de firma de la app, en hexadecimal minúscula sin separadores. */
  readonly certSha256: readonly string[];
  readonly requireDeviceIntegrity: DeviceIntegrity;
  readonly requirePlayRecognized: boolean;
}

export interface IosAttestConfig {
  readonly teamId: string;
  readonly bundleId: string;
  readonly environment: "production" | "development";
}

export interface ClientAttestation {
  readonly mode: AttestMode;
  readonly android?: AndroidAttestConfig;
  readonly ios?: IosAttestConfig;
}

export const ATTEST_MODES: readonly AttestMode[] = ["off", "shadow", "enforce"];
export const DEVICE_INTEGRITY_LEVELS: readonly DeviceIntegrity[] = ["basic", "device", "strong"];

const PACKAGE = /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/;
const TEAM_ID = /^[A-Z0-9]{10}$/;
const BUNDLE = /^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/;
const FINGERPRINT = /^([0-9A-Fa-f]{2}:?){31}[0-9A-Fa-f]{2}$/;
const MAX_CERTS = 10;

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

const normalizeFingerprint = (v: string): string => v.replaceAll(":", "").toLowerCase();

function parseAndroid(raw: unknown): AndroidAttestConfig | undefined {
  if (!isRecord(raw)) return undefined;
  const { packageName, certSha256, requireDeviceIntegrity, requirePlayRecognized } = raw;
  if (typeof packageName !== "string" || !PACKAGE.test(packageName) || packageName.length > 255) {
    return undefined;
  }
  if (!Array.isArray(certSha256) || certSha256.length === 0 || certSha256.length > MAX_CERTS) {
    return undefined;
  }
  const certs = (certSha256 as unknown[]).filter(
    (c): c is string => typeof c === "string" && FINGERPRINT.test(c),
  );
  if (certs.length !== certSha256.length) return undefined;
  const level = DEVICE_INTEGRITY_LEVELS.find((l) => l === requireDeviceIntegrity) ?? "device";
  return {
    packageName,
    certSha256: [...new Set(certs.map(normalizeFingerprint))],
    requireDeviceIntegrity: level,
    requirePlayRecognized: requirePlayRecognized !== false,
  };
}

function parseIos(raw: unknown): IosAttestConfig | undefined {
  if (!isRecord(raw)) return undefined;
  const { teamId, bundleId, environment } = raw;
  if (typeof teamId !== "string" || !TEAM_ID.test(teamId)) return undefined;
  if (typeof bundleId !== "string" || !BUNDLE.test(bundleId) || bundleId.length > 155) {
    return undefined;
  }
  if (environment !== "production" && environment !== "development") return undefined;
  return { teamId, bundleId, environment };
}

/**
 * Lee `Client.attestation`. Ausente, mal formado o `off`: `undefined` (sin atestación). Una
 * plataforma inválida se descarta; si en `shadow`/`enforce` no queda ninguna, también `undefined`.
 */
export function parseAttestation(raw: unknown): ClientAttestation | undefined {
  if (!isRecord(raw)) return undefined;
  const mode = ATTEST_MODES.find((m) => m === raw.mode);
  if (mode === undefined || mode === "off") return undefined;
  const android = parseAndroid(raw.android);
  const ios = parseIos(raw.ios);
  if (android === undefined && ios === undefined) return undefined;
  return {
    mode,
    ...(android === undefined ? {} : { android }),
    ...(ios === undefined ? {} : { ios }),
  };
}

const KEYS: readonly string[] = ["mode", "android", "ios"];
const ANDROID_KEYS: readonly string[] = [
  "packageName",
  "certSha256",
  "requireDeviceIntegrity",
  "requirePlayRecognized",
];
const IOS_KEYS: readonly string[] = ["teamId", "bundleId", "environment"];

export interface ValidatedAttestation {
  readonly problems: readonly string[];
  /** Documento normalizado (huellas en minúscula, valores por defecto aplicados) si no hay problemas. */
  readonly value: Record<string, unknown> | undefined;
}

/** Valida el documento al escribirlo (API de administración): forma cerrada y valores acotados. */
export function validateAttestation(doc: unknown): ValidatedAttestation {
  const problems: string[] = [];
  if (!isRecord(doc)) return { problems: ["attestation"], value: undefined };
  if (Object.keys(doc).some((k) => !KEYS.includes(k))) problems.push("attestation.unknownKey");
  const mode = ATTEST_MODES.find((m) => m === doc.mode);
  if (mode === undefined) problems.push("attestation.mode");
  const out: Record<string, unknown> = { mode };
  if (doc.android !== undefined) {
    const a = doc.android;
    if (!isRecord(a)) {
      problems.push("attestation.android");
    } else {
      if (Object.keys(a).some((k) => !ANDROID_KEYS.includes(k))) {
        problems.push("attestation.android.unknownKey");
      }
      const level = a.requireDeviceIntegrity ?? "device";
      if (!DEVICE_INTEGRITY_LEVELS.includes(level as DeviceIntegrity)) {
        problems.push("attestation.android.requireDeviceIntegrity");
      }
      if (a.requirePlayRecognized !== undefined && typeof a.requirePlayRecognized !== "boolean") {
        problems.push("attestation.android.requirePlayRecognized");
      }
      if (
        typeof a.packageName !== "string" ||
        !PACKAGE.test(a.packageName) ||
        a.packageName.length > 255
      ) {
        problems.push("attestation.android.packageName");
      }
      const certs = a.certSha256;
      if (
        !Array.isArray(certs) ||
        certs.length === 0 ||
        certs.length > MAX_CERTS ||
        (certs as unknown[]).some((c) => typeof c !== "string" || !FINGERPRINT.test(c))
      ) {
        problems.push("attestation.android.certSha256");
      }
      const parsed = parseAndroid({ ...a, requireDeviceIntegrity: level });
      if (parsed !== undefined) out.android = parsed;
    }
  }
  if (doc.ios !== undefined) {
    const i = doc.ios;
    if (!isRecord(i)) {
      problems.push("attestation.ios");
    } else {
      if (Object.keys(i).some((k) => !IOS_KEYS.includes(k))) {
        problems.push("attestation.ios.unknownKey");
      }
      const parsed = parseIos(i);
      if (parsed === undefined) problems.push("attestation.ios");
      else out.ios = parsed;
    }
  }
  if (mode !== undefined && mode !== "off" && doc.android === undefined && doc.ios === undefined) {
    problems.push("attestation.platform");
  }
  return { problems, value: problems.length === 0 ? out : undefined };
}
