// Estado del captcha de un formulario. Patrón: máquina chica con espera — la ranura informa lo que
// pasa (`update`) y el formulario pide el token al enviar (`acquire`), que espera hasta 15 s. El
// envío no se bloquea de antemano: si falta la persona o la verificación tarda, se dice cuál de las
// dos. El token es de un solo uso: tras cada envío, `consume` remonta el widget.
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { MessageKey } from "../i18n";

export type CaptchaStatus = "verifying" | "interaction" | "verified" | "failed";

export interface CaptchaState {
  /** El tenant exige captcha para esta acción. */
  readonly required: boolean;
  /** Token GCT-1 vigente (de un solo uso), si ya se resolvió. */
  readonly token: string | undefined;
  readonly status: CaptchaStatus;
  /** Se venció la espera de un envío: se ofrece reintentar. */
  readonly slow: boolean;
}

export const NO_CAPTCHA: CaptchaState = {
  required: false,
  token: undefined,
  status: "verifying",
  slow: false,
};

export const CAPTCHA_WAIT_MS = 15_000;

export type CaptchaAnswer =
  | { readonly ok: true; readonly token: string | undefined }
  | { readonly ok: false; readonly message: MessageKey };

/** Respuesta para un envío con el estado actual, o `undefined` si todavía hay que esperar. */
function answerFor(s: CaptchaState): CaptchaAnswer | undefined {
  if (!s.required) return { ok: true, token: undefined };
  if (s.token !== undefined) return { ok: true, token: s.token };
  if (s.status === "interaction") return { ok: false, message: "captcha.required" };
  if (s.status === "failed") return { ok: false, message: "captcha.failed" };
  return undefined;
}

export interface CaptchaGate {
  readonly state: CaptchaState;
  /** Cambia tras cada envío o reintento: la ranura monta un widget nuevo. */
  readonly nonce: number;
  /** Un envío está esperando el token. */
  readonly waiting: boolean;
  readonly update: (next: (current: CaptchaState) => CaptchaState) => void;
  readonly acquire: () => Promise<CaptchaAnswer>;
  /** Descarta el token (ya usado) y arranca una verificación nueva. */
  readonly consume: () => void;
}

export function useCaptchaGate(): CaptchaGate {
  const [state, setState] = useState<CaptchaState>(NO_CAPTCHA);
  const [nonce, setNonce] = useState(0);
  const [waiting, setWaiting] = useState(false);
  const current = useRef(NO_CAPTCHA);
  const pending = useRef<((s: CaptchaState) => void) | undefined>(undefined);
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);

  useEffect(
    () => () => {
      if (timer.current !== undefined) clearTimeout(timer.current);
    },
    [],
  );

  const update = useCallback((next: (c: CaptchaState) => CaptchaState) => {
    current.current = next(current.current);
    setState(current.current);
    pending.current?.(current.current);
  }, []);

  const acquire = useCallback((): Promise<CaptchaAnswer> => {
    const now = answerFor(current.current);
    if (now !== undefined) return Promise.resolve(now);
    setWaiting(true);
    return new Promise((resolve) => {
      const finish = (answer: CaptchaAnswer): void => {
        clearTimeout(timer.current);
        pending.current = undefined;
        setWaiting(false);
        resolve(answer);
      };
      pending.current = (s) => {
        const answer = answerFor(s);
        if (answer !== undefined) finish(answer);
      };
      timer.current = setTimeout(() => {
        finish({ ok: false, message: "captcha.slow" });
        update((s) => ({ ...s, slow: true }));
      }, CAPTCHA_WAIT_MS);
    });
  }, [update]);

  const consume = useCallback(() => {
    update((s) => ({ ...s, token: undefined, status: "verifying", slow: false }));
    setNonce((n) => n + 1);
  }, [update]);

  return useMemo(
    () => ({ state, nonce, waiting, update, acquire, consume }),
    [state, nonce, waiting, update, acquire, consume],
  );
}
