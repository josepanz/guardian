// Textos del iframe (es/en/pt). Patrón: diccionario plano con respaldo en inglés.
const DICT = {
  es: {
    verifying: "Verificando…",
    done: "Verificado",
    failed: "No se pudo verificar. Reintentá.",
    retry: "Reintentar",
    submit: "Verificar",
    answer: "Tu respuesta",
    slide: "Deslizá hasta la marca",
    solving: "Resolviendo…",
    notRobot: "No soy un robot",
    retryClick: "Error. Hacé click para reintentar.",
    refresh: "Verificar de nuevo",
    expired: "La verificación venció.",
    rateLimited: "Demasiados intentos. Reintentando en {seconds} s.",
  },
  pt: {
    verifying: "Verificando…",
    done: "Verificado",
    failed: "Não foi possível verificar. Tente novamente.",
    retry: "Tentar novamente",
    submit: "Verificar",
    answer: "Sua resposta",
    slide: "Deslize até a marca",
    solving: "Resolvendo…",
    notRobot: "Não sou um robô",
    retryClick: "Erro. Clique para tentar novamente.",
    refresh: "Verificar novamente",
    expired: "A verificação expirou.",
    rateLimited: "Muitas tentativas. Tentando novamente em {seconds} s.",
  },
  en: {
    verifying: "Verifying…",
    done: "Verified",
    failed: "Verification failed. Try again.",
    retry: "Retry",
    submit: "Verify",
    answer: "Your answer",
    slide: "Slide to the mark",
    solving: "Solving…",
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

export function t(locale: string, key: MessageKey): string {
  const base = locale.toLowerCase().slice(0, 2);
  const table = WIDGET_LOCALES.find((l) => l === base) ?? "en";
  return DICTIONARY[table][key];
}
