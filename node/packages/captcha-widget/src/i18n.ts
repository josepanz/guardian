// Textos del iframe (es/en/pt). Patrón: diccionario plano con respaldo en inglés.
const DICT = {
  es: {
    verifying: "Verificando que no seas un robot",
    done: "Verificación completa",
    failed: "No se pudo verificar. Reintentá.",
    retry: "Reintentar",
    submit: "Verificar",
    answer: "Tu respuesta",
    slide: "Deslizá hasta la marca",
    notRobot: "No soy un robot",
    retryClick: "Error. Hacé click para reintentar.",
    refresh: "Verificar de nuevo",
    expired: "La verificación venció.",
    rateLimited: "Demasiados intentos. Reintentando en {seconds} s.",
  },
  pt: {
    verifying: "Verificando que você não é um robô",
    done: "Verificação concluída",
    failed: "Não foi possível verificar. Tente novamente.",
    retry: "Tentar novamente",
    submit: "Verificar",
    answer: "Sua resposta",
    slide: "Deslize até a marca",
    notRobot: "Não sou um robô",
    retryClick: "Erro. Clique para tentar novamente.",
    refresh: "Verificar novamente",
    expired: "A verificação expirou.",
    rateLimited: "Muitas tentativas. Tentando novamente em {seconds} s.",
  },
  en: {
    verifying: "Verifying you are human",
    done: "Verification complete",
    failed: "Verification failed. Try again.",
    retry: "Retry",
    submit: "Verify",
    answer: "Your answer",
    slide: "Slide to the mark",
    notRobot: "I'm not a robot",
    retryClick: "Error. Click to try again.",
    refresh: "Verify again",
    expired: "Verification expired.",
    rateLimited: "Too many attempts. Retrying in {seconds} s.",
  },
} as const;

export type MessageKey = keyof (typeof DICT)["en"];
// Garantía de tipo: cada idioma tiene exactamente las claves de `en` (si falta una, no compila).
export const DICTIONARY: Readonly<Record<keyof typeof DICT, Readonly<Record<MessageKey, string>>>> =
  DICT;

/** Idiomas del widget. Agregar uno: sumarlo a `DICT` (el tipo exige las mismas claves que `en`). */
export const WIDGET_LOCALES = Object.keys(DICT) as readonly (keyof typeof DICT)[];

export type WidgetLocale = (typeof WIDGET_LOCALES)[number];

/**
 * Idioma base de una etiqueta BCP 47 (`es-PY` -> `es`, `pt_BR` -> `pt`, `EN` -> `en`). Solo
 * idiomas de dos letras (lo que acepta el servidor); cualquier otra cosa es `undefined`.
 */
export function baseLanguage(tag: unknown): string | undefined {
  if (typeof tag !== "string") return undefined;
  const m = /^([A-Za-z]{2})(?:[-_][A-Za-z0-9]{1,8})*$/.exec(tag.trim());
  return m?.[1]?.toLowerCase();
}

/** Primer idioma de la lista que el widget sabe mostrar; sin ninguno, inglés. */
export function resolveLocale(...candidates: readonly (string | undefined)[]): WidgetLocale {
  for (const c of candidates) {
    const base = baseLanguage(c);
    const found = WIDGET_LOCALES.find((l) => l === base);
    if (found !== undefined) return found;
  }
  return "en";
}

export function t(locale: string, key: MessageKey): string {
  return DICTIONARY[resolveLocale(locale)][key];
}
