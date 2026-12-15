// Buckets gruesos derivados del User-Agent. Patrón: función pura, entrada acotada. Solo sirven para
// métricas y diagnóstico (nunca para decidir acceso): el UA lo controla el cliente. No se guarda el
// UA crudo, solo estos buckets de baja cardinalidad.
export const BROWSERS = ["chrome", "firefox", "safari", "edge", "other"] as const;
export const OSES = ["windows", "macos", "linux", "android", "ios", "other"] as const;
export type BrowserBucket = (typeof BROWSERS)[number];
export type OsBucket = (typeof OSES)[number];

const UA_MAX = 400;

export function uaBuckets(ua: string | undefined): { browser: BrowserBucket; os: OsBucket } {
  const s = (ua ?? "").slice(0, UA_MAX);
  let browser: BrowserBucket = "other";
  if (/Edg(?:e|A|iOS)?\//.test(s)) browser = "edge";
  else if (/Firefox\/|FxiOS\//.test(s)) browser = "firefox";
  else if (/Chrome\/|CriOS\/|Chromium\//.test(s)) browser = "chrome";
  else if (s.includes("Safari/") && s.includes("Version/")) browser = "safari";
  let os: OsBucket = "other";
  if (/iPhone|iPad|iPod/.test(s)) os = "ios";
  else if (s.includes("Android")) os = "android";
  else if (s.includes("Windows")) os = "windows";
  else if (/Mac OS X|Macintosh/.test(s)) os = "macos";
  else if (/Linux|X11|CrOS/.test(s)) os = "linux";
  return { browser, os };
}

export const isBrowser = (v: unknown): v is BrowserBucket =>
  (BROWSERS as readonly unknown[]).includes(v);
export const isOs = (v: unknown): v is OsBucket => (OSES as readonly unknown[]).includes(v);

/** Señales de que quien pide el desafío no es un navegador normal: UA vacío/headless o sin Accept-Language. */
export function suspiciousClient(
  ua: string | undefined,
  acceptLanguage: string | undefined,
): boolean {
  const s = (ua ?? "").trim().slice(0, UA_MAX);
  if (s === "" || /HeadlessChrome|PhantomJS|Puppeteer|Playwright|Selenium/i.test(s)) return true;
  return (acceptLanguage ?? "").trim() === "";
}
