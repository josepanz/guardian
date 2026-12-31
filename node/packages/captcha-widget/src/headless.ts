// Entrada headless (`@josepanz/guardian-captcha-widget/headless`): SOLO la lógica del captcha, sin
// iframe ni DOM propio, para UIs propias. Patrón: orquestador con estrategia de respuesta — el
// llamador implementa `answer(challenge)` para los desafíos interactivos (aritmética, acertijo,
// slider, gateway); el PoW se resuelve solo. Debe correr en el origen del servidor de captcha (o con
// CORS habilitado por la política del sitio): el servidor sigue verificando TODO y el token es de
// un solo uso (GCT-1).
import { CaptchaApi, isWebdriver, type Challenge, type InteractionSignals } from "./api";
import { baseLanguage } from "./i18n";
import { solvePow } from "./pow";

export { CaptchaApi, parseChallenge } from "./api";
export type { Challenge, InteractionSignals, SolveResponse } from "./api";
export { leadingZeroBits, solvePow } from "./pow";
export { parseThemeTokens, themeFromData, themeQuery } from "./theme";
export type { ThemeMode, ThemeTokens } from "./theme";
export { isTrustedMessage, parseFrameMessage, parseParentMessage, NAMESPACE } from "./protocol";

export interface HeadlessCaptchaOptions {
  readonly sitekey: string;
  /** Origen del servidor de captcha. */
  readonly baseUrl: string;
  /** Host del sitio que usa el captcha (debe figurar en los hostnames del sitio). */
  readonly host: string;
  readonly action?: string;
  readonly locale?: string;
  /** Dato del integrador que `siteverify` devuelve (auth-server 1.13.0 o posterior). */
  readonly cdata?: string;
  /** Respuesta a un desafío no automático; el PoW no pasa por acá. */
  readonly answer: (challenge: Challenge) => Promise<unknown>;
  /** Campo señuelo (honeypot): déjalo vacío salvo que tu UI lo muestre. */
  readonly honeypot?: string;
  /** Intentos máximos (default 3). */
  readonly attempts?: number;
  /**
   * La UI propia muestra su casilla cuando el servidor exige click (`challenge.interaction ===
   * "click"`): debe resolver cuando la persona actúa, con las señales medidas. Sin esta función,
   * un sitio que exige click hace fallar el canje (nunca se simula una interacción).
   */
  readonly interact?: (
    challenge: Challenge,
  ) => Promise<Pick<InteractionSignals, "interacted"> & Partial<InteractionSignals>>;
}

export interface CaptchaToken {
  readonly token: string;
  /** Epoch en segundos. */
  readonly expiresAt: number;
}

/** Quita las barras finales en tiempo lineal (sin regex, evita backtracking). */
function stripTrailingSlashes(url: string): string {
  let end = url.length;
  while (end > 0 && url.charCodeAt(end - 1) === 47) end--;
  return url.slice(0, end);
}

/** Corre el flujo issue -> solve -> redeem y devuelve el token, o `undefined` si no se resolvió. */
export async function runHeadlessCaptcha(
  options: HeadlessCaptchaOptions,
  api: CaptchaApi = new CaptchaApi(stripTrailingSlashes(options.baseUrl), options.sitekey),
): Promise<CaptchaToken | undefined> {
  const action = options.action ?? "default";
  // Idioma base (`es-PY` -> `es`); una etiqueta inválida no se envía (rige el del sitio).
  const locale = options.locale === undefined ? "es" : baseLanguage(options.locale);
  const hp = options.honeypot ?? "";
  let challenge = await api.issue(options.host, action, locale, hp, options.cdata);
  let click: Partial<InteractionSignals> | undefined;
  for (let attempt = 0; attempt < (options.attempts ?? 3); attempt++) {
    if (
      challenge.interaction === "click" &&
      click === undefined &&
      options.interact !== undefined
    ) {
      click = await options.interact(challenge);
    }
    const started = Date.now();
    const answer = await collect(challenge, options);
    const solveMs = Date.now() - started;
    const res = await api.solve(challenge.challenge, answer, hp);
    if (res.success) {
      return api.redeem(res.ticket, {
        interacted: click?.interacted ?? false,
        webdriver: isWebdriver(),
        solveMs,
        ...(click?.clickDelayMs === undefined ? {} : { clickDelayMs: click.clickDelayMs }),
        ...(click?.pointerMoves === undefined ? {} : { pointerMoves: click.pointerMoves }),
      });
    }
    challenge = res.next ?? (await api.issue(options.host, action, locale, hp, options.cdata));
  }
  return undefined;
}

/** PoW automático; el resto lo decide la UI. Params inválidos son un error (no se adivinan). */
export function collect(
  challenge: Challenge,
  options: Pick<HeadlessCaptchaOptions, "answer">,
): Promise<unknown> {
  if (challenge.kind === "bypass") return Promise.resolve({});
  if (challenge.kind !== "pow") return options.answer(challenge);
  const { seed, bits } = challenge.params;
  if (typeof seed !== "string" || typeof bits !== "number")
    return Promise.reject(new Error("bad-params"));
  return solvePow(seed, bits).then((nonce) => ({ nonce }));
}
