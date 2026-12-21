// Tipo de cliente, tipo de aplicación y redirect URIs del alta de un cliente OAuth, con validación en
// vivo según el tipo (RFC 8252 para las apps nativas). Campos NO controlados por FormData: el estado
// local solo alimenta los mensajes; el cuerpo lo arma la página y el servidor valida de nuevo.
import { useEffect, useState } from "react";
import { tenantPath } from "../api/http";
import { bool, obj } from "../api/parse";
import { Area, Select } from "../components/ui";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";
import type { Translate } from "../i18n";
import { type ApplicationKind, redirectProblems } from "./redirect-rules";

const splitLines = (raw: string): string[] =>
  raw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l !== "");

const rulesParser = obj<{ production: boolean }>({ production: bool });

/**
 * `production` del servidor (`GET .../clients/rules`): decide si un cliente web admite `http` a loopback.
 * Hasta saberlo (o si no se puede leer) se asume producción: lo más estricto, nunca más permisivo.
 */
export function useServerProduction(): boolean {
  const { api, can, tenantId } = useSession();
  const [production, setProduction] = useState(true);
  const allowed = can("clients:read");
  useEffect(() => {
    if (!allowed) return;
    let cancelled = false;
    api
      .get(tenantPath(tenantId, "/clients/rules"), rulesParser)
      .then((r) => {
        if (!cancelled) setProduction(r.production);
      })
      .catch(() => {
        if (!cancelled) setProduction(true);
      });
    return () => {
      cancelled = true;
    };
  }, [api, allowed, tenantId]);
  return production;
}

function Problems(props: {
  readonly t: Translate;
  readonly uris: readonly string[];
  readonly kind: ApplicationKind;
  readonly production: boolean;
}) {
  const found = redirectProblems(props.uris, props.kind, props.production);
  if (found.length === 0) return null;
  return (
    <ul className="gd-hint" role="status" aria-live="polite">
      {found.map((f) => (
        <li key={`${String(f.line)}-${f.problem}`}>
          {props.t(`oauthClients.redirectProblem.${f.problem}`, { line: String(f.line) })}
        </li>
      ))}
    </ul>
  );
}

export function ClientRedirectFields(props: {
  readonly appType: ApplicationKind;
  readonly onAppType: (v: ApplicationKind) => void;
  readonly kind: "public" | "confidential";
  readonly onKind: (v: "public" | "confidential") => void;
}) {
  const { t } = useI18n();
  const { appType, kind } = props;
  const [redirects, setRedirects] = useState("");
  const [postLogout, setPostLogout] = useState("");
  const native = appType === "native";
  const production = useServerProduction();
  return (
    <>
      <Select
        label={t("oauthClients.kind")}
        name="type"
        value={kind}
        onChange={(e) => {
          props.onKind(e.target.value === "confidential" ? "confidential" : "public");
        }}
        options={[
          { value: "public", label: t("oauthClients.kind.public") },
          { value: "confidential", label: t("oauthClients.kind.confidential") },
        ]}
      />
      <Select
        label={t("oauthClients.appType")}
        name="appType"
        help={t("help.oauth.appType")}
        value={appType}
        onChange={(e) => {
          const next = e.target.value === "native" ? "native" : "web";
          props.onAppType(next);
          if (next === "native") props.onKind("public");
        }}
        options={[
          { value: "web", label: t("oauthClients.appType.web") },
          { value: "native", label: t("oauthClients.appType.native") },
        ]}
      />
      {native && kind !== "public" && (
        <p className="gd-hint" role="status">
          {t("oauthClients.nativePublicOnly")}
        </p>
      )}
      <Area
        label={t("oauthClients.redirects")}
        name="redirects"
        hint={t(native ? "oauthClients.redirectsHint.native" : "oauthClients.redirectsHint")}
        help={native ? t("help.oauth.nativeRedirects") : undefined}
        onChange={(e) => {
          setRedirects(e.target.value);
        }}
      />
      <Problems t={t} uris={splitLines(redirects)} kind={appType} production={production} />
      <Area
        label={t("oauthClients.postLogout")}
        name="postLogout"
        onChange={(e) => {
          setPostLogout(e.target.value);
        }}
      />
      <Problems t={t} uris={splitLines(postLogout)} kind={appType} production={production} />
    </>
  );
}
