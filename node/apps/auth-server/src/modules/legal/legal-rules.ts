// Reglas puras de los documentos legales versionados (oleada 19d). Patrón: funciones sin E/S con
// razones cerradas (nombres de campo, nunca el valor recibido) y el cálculo de "falta aceptar",
// aislado para probarlo sin base. Un documento es de un tipo del catálogo cerrado; su contenido son
// enlaces https y/o un texto corto por idioma, que la UI muestra siempre como TEXTO (nunca HTML).

/** Catálogo cerrado de tipos (ampliable sumando el valor acá y en el CHECK de la migración). */
export const LEGAL_TYPES = ["terms", "privacy"] as const;
export type LegalType = (typeof LEGAL_TYPES)[number];
export const isLegalType = (v: unknown): v is LegalType =>
  typeof v === "string" && (LEGAL_TYPES as readonly string[]).includes(v);

export const LEGAL_LANGS = ["es", "en", "pt"] as const;
export type LegalLang = (typeof LEGAL_LANGS)[number];

// `type` y no `interface`: así es asignable a `Prisma.InputJsonValue` (columna JSONB `content`).
export type LegalLangContent = Readonly<{ url?: string; text?: string }>;
export type LegalContent = Partial<Record<LegalLang, LegalLangContent>>;

export const MAX_LEGAL_URL = 2048;
export const MAX_LEGAL_TEXT = 2000;

function hasControl(s: string): boolean {
  for (let i = 0; i < s.length; i += 1) {
    const code = s.charCodeAt(i);
    if (code < 32 && code !== 10) return true;
  }
  return false;
}

function isHttpsUrl(raw: string): boolean {
  if (raw.length === 0 || raw.length > MAX_LEGAL_URL || hasControl(raw) || /\s/.test(raw)) {
    return false;
  }
  try {
    const u = new URL(raw);
    return u.protocol === "https:" && u.username === "" && u.password === "" && u.hostname !== "";
  } catch {
    return false;
  }
}

/** Razones cerradas de un `content` inválido (vacío = válido): al menos un idioma con enlace o texto. */
export function contentProblems(raw: unknown): string[] {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return ["content"];
  const problems = new Set<string>();
  let any = false;
  for (const [lang, entry] of Object.entries(raw)) {
    if (!(LEGAL_LANGS as readonly string[]).includes(lang)) {
      problems.add("content.lang");
      continue;
    }
    if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
      problems.add("content");
      continue;
    }
    const { url, text, ...rest } = entry as Record<string, unknown>;
    if (Object.keys(rest).length > 0) problems.add("content");
    if (url !== undefined && (typeof url !== "string" || !isHttpsUrl(url)))
      problems.add("content.url");
    if (
      text !== undefined &&
      (typeof text !== "string" ||
        text.trim() === "" ||
        text.length > MAX_LEGAL_TEXT ||
        hasControl(text))
    ) {
      problems.add("content.text");
    }
    if (url !== undefined || text !== undefined) any = true;
    else problems.add("content");
  }
  if (!any) problems.add("content.empty");
  return [...problems];
}

/** Contenido normalizado (solo idiomas y campos conocidos, texto recortado). */
export function normalizeContent(raw: unknown): LegalContent {
  const out: Record<string, LegalLangContent> = {};
  if (typeof raw !== "object" || raw === null) return out;
  for (const lang of LEGAL_LANGS) {
    const entry = (raw as Record<string, unknown>)[lang];
    if (typeof entry !== "object" || entry === null) continue;
    const { url, text } = entry as Record<string, unknown>;
    const item: { url?: string; text?: string } = {};
    if (typeof url === "string") item.url = url;
    if (typeof text === "string") item.text = text.trim();
    if (item.url !== undefined || item.text !== undefined) out[lang] = item;
  }
  return out;
}

export interface LegalDocLike {
  readonly id: string;
  readonly type: string;
  readonly version: number;
  readonly required: boolean;
  readonly effectiveFrom: Date;
  readonly deletedAt: Date | null;
}

/** Versión VIGENTE de cada tipo: la viva más alta cuya vigencia ya empezó. */
export function currentDocuments<T extends LegalDocLike>(docs: readonly T[], now: Date): T[] {
  const best = new Map<string, T>();
  for (const d of docs) {
    if (d.deletedAt !== null || d.effectiveFrom.getTime() > now.getTime()) continue;
    const cur = best.get(d.type);
    if (cur === undefined || d.version > cur.version) best.set(d.type, d);
  }
  return [...best.values()].sort((a, b) => a.type.localeCompare(b.type));
}

/**
 * Lo que la persona todavía debe aceptar: documentos vigentes, bloqueantes (`required`) cuya versión
 * vigente no figura entre las aceptadas (ids de documento, no de tipo: una versión nueva obliga a
 * aceptar de nuevo).
 */
export function missingAcceptance<T extends LegalDocLike>(
  docs: readonly T[],
  acceptedDocumentIds: ReadonlySet<string>,
  now: Date,
): T[] {
  return currentDocuments(docs, now).filter((d) => d.required && !acceptedDocumentIds.has(d.id));
}
