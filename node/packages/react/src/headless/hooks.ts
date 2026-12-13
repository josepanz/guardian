// Hooks headless de las pantallas hospedadas: la lógica y el estado, sin una sola etiqueta ni clase.
// Patrón: hook por pantalla sobre `InteractionClient` — quien quiera su propia UI completa los usa
// sin las apps. El CSRF, los reintentos y el parseo defensivo viven en el cliente; el siguiente paso
// (`next`) lo decide siempre el servidor. `startAuthentication` se inyecta (p. ej. el de
// `@simplewebauthn/browser`): así el SDK no arrastra dependencias de WebAuthn.
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useAction, type ActionState } from "./actions.js";
import {
  HeadlessError,
  InteractionClient,
  type FetchFn,
  type HeadlessOptions,
  type InteractionView,
  type MfaState,
  type NextStep,
} from "./client.js";
import { AccountClient, type Account } from "./account.js";

/**
 * El `fetch` se lee por referencia: un `fetch` en línea (nueva identidad en cada render) no recrea
 * el cliente ni vuelve a disparar la carga.
 */
function useStableFetch(f: FetchFn | undefined): FetchFn {
  const ref = useRef(f);
  useEffect(() => {
    ref.current = f;
  });
  return useCallback((input, init) => (ref.current ?? fetch)(input, init), []);
}

function useClient(options: HeadlessOptions | undefined): InteractionClient {
  const fetchFn = useStableFetch(options?.fetch);
  const baseUrl = options?.baseUrl;
  return useMemo(
    () => new InteractionClient({ fetch: fetchFn, ...(baseUrl === undefined ? {} : { baseUrl }) }),
    [baseUrl, fetchFn],
  );
}

export interface UseLoginOptions extends HeadlessOptions {
  readonly interactionId: string;
}

export interface UseLogin extends ActionState {
  /** Descripción de la interacción (tenant, cliente, federación, passkey); `undefined` mientras carga. */
  readonly view: InteractionView | undefined;
  readonly next: NextStep | undefined;
  readonly submit: (
    email: string,
    password: string,
    captchaToken?: string,
  ) => Promise<NextStep | undefined>;
  readonly federate: (sourceId: string) => Promise<NextStep | undefined>;
}

export function useLogin(options: UseLoginOptions): UseLogin {
  const client = useClient(options);
  const { interactionId } = options;
  const [view, setView] = useState<InteractionView | undefined>(undefined);
  const [next, setNext] = useState<NextStep | undefined>(undefined);
  const action = useAction();
  useEffect(() => {
    let cancelled = false;
    void action.run(async () => {
      const v = await client.view(interactionId);
      if (!cancelled) setView(v);
    });
    return () => {
      cancelled = true;
    };
  }, [client, interactionId, action.run]);
  const finish = useCallback(
    async (fn: () => Promise<NextStep>) => {
      const result = await action.run(fn);
      if (result !== undefined) setNext(result);
      return result;
    },
    [action],
  );
  return {
    status: action.status,
    error: action.error,
    view,
    next,
    submit: (email, password, captchaToken) =>
      finish(() => client.login(interactionId, email, password, captchaToken)),
    federate: (sourceId) => finish(() => client.federate(interactionId, sourceId)),
  };
}

export interface UseMfaOptions extends HeadlessOptions {
  readonly interactionId: string;
}

export interface UseMfa extends ActionState {
  readonly state: MfaState | undefined;
  readonly next: NextStep | undefined;
  readonly sendOtp: (factorId: string) => Promise<boolean>;
  readonly verify: (
    method: "totp" | "otp" | "recovery",
    code: string,
    factorId?: string,
  ) => Promise<NextStep | undefined>;
}

export function useMfa(options: UseMfaOptions): UseMfa {
  const client = useClient(options);
  const { interactionId } = options;
  const [state, setState] = useState<MfaState | undefined>(undefined);
  const [next, setNext] = useState<NextStep | undefined>(undefined);
  const action = useAction();
  useEffect(() => {
    let cancelled = false;
    void action.run(async () => {
      const s = await client.mfaState(interactionId);
      if (!cancelled) setState(s);
    });
    return () => {
      cancelled = true;
    };
  }, [client, interactionId, action.run]);
  return {
    status: action.status,
    error: action.error,
    state,
    next,
    sendOtp: async (factorId) =>
      (await action.run(async () => {
        await client.sendOtp(interactionId, factorId);
        return true;
      })) === true,
    verify: async (method, code, factorId) => {
      const result = await action.run(() =>
        client.verifyMfa(interactionId, method, code, factorId),
      );
      if (result !== undefined) setNext(result);
      return result;
    },
  };
}

/** Ceremonia WebAuthn del navegador (p. ej. `startAuthentication` de `@simplewebauthn/browser`). */
export type StartAuthentication = (options: { readonly optionsJSON: unknown }) => Promise<unknown>;

export interface UsePasskeyOptions extends HeadlessOptions {
  readonly interactionId: string;
  readonly startAuthentication: StartAuthentication;
  /** `mfa` usa el segundo factor WebAuthn; por defecto `login` (passkey como primer factor). */
  readonly purpose?: "login" | "mfa";
}

export interface UsePasskey extends ActionState {
  readonly supported: boolean;
  readonly next: NextStep | undefined;
  readonly authenticate: () => Promise<NextStep | undefined>;
}

export function usePasskey(options: UsePasskeyOptions): UsePasskey {
  const client = useClient(options);
  const { interactionId, startAuthentication, purpose = "login" } = options;
  const [next, setNext] = useState<NextStep | undefined>(undefined);
  const action = useAction();
  const supported = typeof window !== "undefined" && "PublicKeyCredential" in window;
  const authenticate = useCallback(async () => {
    const result = await action.run(async () => {
      const optionsJSON =
        purpose === "mfa"
          ? await client.webauthnOptions(interactionId)
          : await client.passkeyOptions(interactionId);
      // La ceremonia del navegador puede cancelarse: se informa como 401 (no autenticado).
      let response: unknown;
      try {
        response = await startAuthentication({ optionsJSON });
      } catch {
        throw new HeadlessError(401);
      }
      return purpose === "mfa"
        ? client.webauthnVerify(interactionId, response)
        : client.passkeyVerify(interactionId, response);
    });
    if (result !== undefined) setNext(result);
    return result;
  }, [action, client, interactionId, purpose, startAuthentication]);
  return { status: action.status, error: action.error, supported, next, authenticate };
}

export interface UseAccountOptions extends HeadlessOptions {
  /** Cliente BFF de "Mi cuenta"; el `fetch` debe ser el de `GuardianHttp` (CSRF y refresh). */
  readonly fetch: NonNullable<HeadlessOptions["fetch"]>;
}

export interface UseAccount extends ActionState {
  readonly account: Account | undefined;
  readonly reload: () => void;
  readonly removeFactor: (id: string) => Promise<boolean>;
  readonly regenerateRecoveryCodes: () => Promise<readonly string[] | undefined>;
  readonly changePassword: (current: string, next: string) => Promise<boolean>;
  readonly revokeSession: (id: string) => Promise<boolean>;
  readonly revokeOtherSessions: () => Promise<number | undefined>;
}

export function useAccount(options: UseAccountOptions): UseAccount {
  const fetchFn = useStableFetch(options.fetch);
  const { baseUrl } = options;
  const client = useMemo(
    () => new AccountClient({ fetch: fetchFn, ...(baseUrl === undefined ? {} : { baseUrl }) }),
    [baseUrl, fetchFn],
  );
  const [account, setAccount] = useState<Account | undefined>(undefined);
  const [tick, setTick] = useState(0);
  const action = useAction();
  const run = useRef(action.run);
  useEffect(() => {
    run.current = action.run;
  });
  useEffect(() => {
    let cancelled = false;
    void run.current(async () => {
      const a = await client.me();
      if (!cancelled) setAccount(a);
    });
    return () => {
      cancelled = true;
    };
  }, [client, tick]);
  const reload = useCallback(() => {
    setTick((n) => n + 1);
  }, []);
  const mutate = useCallback(
    async <T>(fn: () => Promise<T>): Promise<T | undefined> => {
      const result = await action.run(fn);
      if (result !== undefined) reload();
      return result;
    },
    [action, reload],
  );
  return {
    status: action.status,
    error: action.error,
    account,
    reload,
    removeFactor: async (id) =>
      (await mutate(async () => {
        await client.removeFactor(id);
        return true;
      })) === true,
    regenerateRecoveryCodes: () => mutate(() => client.regenerateRecovery()),
    changePassword: async (current, next) =>
      (await mutate(async () => {
        await client.changePassword(current, next);
        return true;
      })) === true,
    revokeSession: async (id) =>
      (await mutate(async () => {
        await client.revokeSession(id);
        return true;
      })) === true,
    revokeOtherSessions: () => mutate(() => client.revokeOthers()),
  };
}
