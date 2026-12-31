// Sesión de la consola: quién es el administrador, qué puede ver (los permisos solo guían la UI; el
// servidor decide) y sobre qué tenant opera. Patrón: context + proveedor. Sin sesión inicia el login
// BFF del servidor una sola vez (con `?login=failed` muestra el error y un botón: sin bucles). El
// step-up (RFC 9470) es global: cualquier acción que el servidor rechace con
// `insufficient_user_authentication` muestra un aviso con el botón que reautentica.
import { hasPermission } from "@josepanz/guardian-react";
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import {
  ApiError,
  StepUpRequiredError,
  bffLoginUrl,
  type ConsoleApi,
  type StepUpChallenge,
} from "../api/http";
import { me as parseMe, type Me } from "../api/models";
import type { MessageKey, Translate } from "../i18n";
import { useI18n } from "../i18n/I18nProvider";

export interface TenantRef {
  readonly id: string;
  readonly slug: string;
  readonly name: string;
}

interface SessionValue {
  readonly me: Me;
  readonly api: ConsoleApi;
  /** Tenant sobre el que se opera (id público). */
  readonly tenantId: string;
  /** Datos legibles del tenant sobre el que se opera (el id público es opaco). */
  readonly operatingTenant: TenantRef;
  readonly setOperatingTenant: (tenant: TenantRef) => void;
  readonly can: (permission: string) => boolean;
  readonly stepUp: StepUpChallenge | undefined;
  /** Traduce un error a mensaje; si es step-up lo deja como aviso global y devuelve `undefined`. */
  readonly describe: (e: unknown) => string | undefined;
  readonly reauthenticate: () => void;
  readonly clearStepUp: () => void;
  readonly logout: () => Promise<void>;
}

const Ctx = createContext<SessionValue | undefined>(undefined);

export function useSession(): SessionValue {
  const v = useContext(Ctx);
  if (v === undefined) throw new Error("useSession requiere <SessionProvider>");
  return v;
}

/** Razones cerradas del servidor con texto propio; el resto se muestra como código. */
const REASON_KEYS = {
  "url.format": "reason.url.format",
  "url.scheme": "reason.url.scheme",
  "url.query": "reason.url.query",
  "url.host": "reason.url.host",
  "url.destination": "reason.url.destination",
  // Resguardo del login propio en sitios de captcha (también al reactivar un sitio desde la lista).
  "enforcedActions.loginUiHostNotAllowed":
    "captchaCfg.problem.enforcedActions.loginUiHostNotAllowed",
  "enforcedActions.providerRenderHost": "captchaCfg.problem.enforcedActions.providerRenderHost",
} as const satisfies Record<string, MessageKey>;

const UNKNOWN_PERMISSION = "permission.unknown:";

// Razones de los atributos extensibles (oleada 22): `<clave>.<razón>` por campo o `attributes.<razón>`.
const ATTRIBUTE_REASON =
  /^([a-z][a-z0-9_]{0,39})\.(unknown|type|required|maxLength|min|max|pattern|option|items|readonly)$/;
const ATTRIBUTE_GLOBAL: Readonly<Record<string, MessageKey>> = {
  "attributes.tooLarge": "reason.attr.tooLarge",
  "attributes.tooMany": "reason.attr.tooMany",
  "attributes.key": "reason.attr.badKey",
  "attributes.type": "reason.attr.generic",
};

function reasonText(t: Translate, reason: string): string {
  const global = Object.hasOwn(ATTRIBUTE_GLOBAL, reason) ? ATTRIBUTE_GLOBAL[reason] : undefined;
  if (global !== undefined) return t(global);
  const attr = ATTRIBUTE_REASON.exec(reason);
  if (attr?.[1] !== undefined && attr[2] !== undefined) {
    return t(`reason.attr.${attr[2]}` as MessageKey, { key: attr[1] });
  }
  if (reason.startsWith(UNKNOWN_PERMISSION)) {
    return t("reason.permission.unknown", { key: reason.slice(UNKNOWN_PERMISSION.length) });
  }
  if (reason === "permission.format") return t("reason.permission.format");
  const keys: Readonly<Record<string, MessageKey>> = REASON_KEYS;
  const key = Object.hasOwn(keys, reason) ? keys[reason] : undefined;
  return key === undefined ? reason : t(key);
}

/** Mensaje genérico por estado HTTP: el cuerpo del servidor nunca llega a la pantalla. */
export function messageFor(t: Translate, e: unknown): string {
  const status = e instanceof ApiError ? e.status : 0;
  const trace =
    e instanceof ApiError && e.traceId !== undefined ? t("err.trace", { id: e.traceId }) : "";
  if (status === 422 && e instanceof ApiError && e.reasons.length > 0) {
    const hint = e.reasons.some((r) => r.startsWith("permission."))
      ? ` ${t("reason.permission.hint")}`
      : "";
    return `${t("err.invalidReasons", { reasons: e.reasons.map((r) => reasonText(t, r)).join("; ") })}${hint}${trace}`;
  }
  if (status === 400 || status === 422) return `${t("err.invalid")}${trace}`;
  if (status === 403) return `${t("err.forbidden")}${trace}`;
  if (status === 404) return `${t("err.notFound")}${trace}`;
  if (status === 409) return `${t("err.conflict")}${trace}`;
  if (status === 429) return t("err.rateLimited");
  return `${t("err.generic")}${trace}`;
}

type Phase = "loading" | "anonymous" | "failed" | "ready";

export function SessionProvider(props: {
  readonly api: ConsoleApi;
  readonly clientId: string;
  readonly go: (url: string) => void;
  readonly loginFailed: boolean;
  readonly children: ReactNode;
}) {
  const { api, clientId, go, loginFailed } = props;
  const { t } = useI18n();
  const [phase, setPhase] = useState<Phase>("loading");
  const [me, setMe] = useState<Me | undefined>(undefined);
  const [operating, setOperating] = useState<TenantRef | undefined>(undefined);
  const [stepUp, setStepUp] = useState<StepUpChallenge | undefined>(undefined);

  useEffect(() => {
    let cancelled = false;
    api
      .get("/v1/me", parseMe)
      .then((value) => {
        if (cancelled) return;
        setMe(value);
        setOperating(value.tenant);
        setPhase("ready");
      })
      .catch((e: unknown) => {
        if (!cancelled)
          setPhase(e instanceof ApiError && e.status === 401 ? "anonymous" : "failed");
      });
    return () => {
      cancelled = true;
    };
  }, [api]);

  const returnTo =
    window.location.pathname + window.location.search.replace(/[?&]login=failed/, "");
  useEffect(() => {
    if (phase === "anonymous" && !loginFailed) go(bffLoginUrl(clientId, returnTo));
  }, [phase, loginFailed, clientId, returnTo, go]);

  const describe = useCallback(
    (e: unknown): string | undefined => {
      if (e instanceof StepUpRequiredError) {
        setStepUp(e.challenge);
        return undefined;
      }
      if (e instanceof ApiError && e.status === 401) {
        setPhase("anonymous");
        return undefined;
      }
      return messageFor(t, e);
    },
    [t],
  );

  const value = useMemo<SessionValue | undefined>(() => {
    if (me === undefined || operating === undefined) return undefined;
    return {
      me,
      api,
      tenantId: operating.id,
      operatingTenant: operating,
      setOperatingTenant: setOperating,
      can: (permission) => hasPermission(me.permissions, permission),
      stepUp,
      describe,
      reauthenticate: () => {
        go(bffLoginUrl(clientId, returnTo, stepUp));
      },
      clearStepUp: () => {
        setStepUp(undefined);
      },
      logout: async () => {
        await api.logout();
        go("/");
      },
    };
  }, [me, operating, api, stepUp, describe, go, clientId, returnTo]);

  if (phase === "ready" && value !== undefined)
    return <Ctx.Provider value={value}>{props.children}</Ctx.Provider>;
  return (
    <main className="gd-card">
      <h1>{t("session.title")}</h1>
      {phase === "loading" && <p>{t("session.loading")}</p>}
      {(loginFailed || phase === "failed") && (
        <p role="alert" className="gd-alert">
          {t("session.failed")}
        </p>
      )}
      {phase === "anonymous" && (
        <button
          className="gd-button"
          type="button"
          onClick={() => {
            go(bffLoginUrl(clientId, returnTo));
          }}
        >
          {t("session.login")}
        </button>
      )}
    </main>
  );
}
