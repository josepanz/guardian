// `GuardianProvider`: sesión BFF en React. La identidad (sujeto y permisos para la UI) viene de
// `sessionPath` del BFF con cookies HttpOnly; JAMÁS hay tokens en JS. Expone `fetch` con CSRF y
// refresh automáticos, `useHasPermission` y `<RequirePermission>`. Los permisos solo guían la UI.
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { GuardianHttp, type GuardianHttpOptions } from "./http.js";
import { hasPermission } from "./permissions.js";

export interface SessionInfo {
  readonly subject: string;
  readonly permissions: readonly string[];
  readonly [claim: string]: unknown;
}

export type SessionState =
  | { readonly status: "loading" }
  | { readonly status: "anonymous" }
  | { readonly status: "authenticated"; readonly session: SessionInfo };

export interface GuardianContextValue {
  readonly state: SessionState;
  /** `fetch` del BFF con cookies, CSRF automático y refresh transparente ante 401. */
  readonly fetch: (path: string, init?: RequestInit) => Promise<Response>;
  /** Vuelve a leer la sesión (p. ej. tras el login). */
  readonly reload: () => Promise<void>;
}

const Ctx = createContext<GuardianContextValue | undefined>(undefined);

export interface GuardianProviderProps extends GuardianHttpOptions {
  readonly sessionPath?: string;
  readonly children?: ReactNode;
}

/** Acepta `subject` o `sub` (OIDC `/userinfo`); `permissions` es opcional. */
function parseSession(body: unknown): SessionInfo | undefined {
  if (typeof body !== "object" || body === null) return undefined;
  const subject = "subject" in body ? body.subject : "sub" in body ? body.sub : undefined;
  const permissions =
    "permissions" in body && Array.isArray(body.permissions) ? body.permissions : [];
  if (typeof subject !== "string" || subject === "") return undefined;
  return {
    ...body,
    subject,
    permissions: permissions.filter((p): p is string => typeof p === "string"),
  };
}

export function GuardianProvider(props: GuardianProviderProps): ReactNode {
  const { sessionPath = "/v1/session", children, ...httpOptions } = props;
  const [state, setState] = useState<SessionState>({ status: "loading" });
  const optionsRef = useRef(httpOptions);
  optionsRef.current = httpOptions;

  const http = useMemo(
    () =>
      new GuardianHttp({
        ...optionsRef.current,
        onSessionLost: () => {
          setState({ status: "anonymous" });
          optionsRef.current.onSessionLost?.();
        },
      }),
    [],
  );

  const reload = useCallback(async (): Promise<void> => {
    try {
      const res = await http.fetch(sessionPath);
      const session = res.ok ? parseSession(await res.json().catch(() => undefined)) : undefined;
      setState(
        session === undefined ? { status: "anonymous" } : { status: "authenticated", session },
      );
    } catch {
      setState({ status: "anonymous" }); // fallo cerrado: sin sesión verificable no hay permisos
    }
  }, [http, sessionPath]);

  useEffect(() => {
    void reload();
  }, [reload]);

  const value = useMemo<GuardianContextValue>(
    () => ({ state, fetch: (p, i) => http.fetch(p, i), reload }),
    [state, http, reload],
  );
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useGuardian(): GuardianContextValue {
  const v = useContext(Ctx);
  if (v === undefined) throw new Error("GUARDIAN_PROVIDER_MISSING");
  return v;
}

export const useSession = (): SessionState => useGuardian().state;

/** `true` solo con sesión autenticada que cubra el permiso (comodín `recurso:*` incluido). */
export function useHasPermission(permission: string): boolean {
  const { state } = useGuardian();
  return state.status === "authenticated" && hasPermission(state.session.permissions, permission);
}

export interface RequirePermissionProps {
  readonly permission: string;
  readonly fallback?: ReactNode;
  readonly children?: ReactNode;
}

/** Renderiza `children` solo con el permiso; mientras carga o sin permiso, `fallback`. */
export function RequirePermission({
  permission,
  fallback = null,
  children,
}: RequirePermissionProps): ReactNode {
  return useHasPermission(permission) ? children : fallback;
}
