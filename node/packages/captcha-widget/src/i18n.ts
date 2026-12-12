// Textos del iframe (es/en). Patrón: diccionario plano con respaldo en inglés.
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
  },
} as const;

export type MessageKey = keyof (typeof DICT)["en"];

export function t(locale: string, key: MessageKey): string {
  const table = locale === "es" ? DICT.es : DICT.en;
  return table[key];
}
