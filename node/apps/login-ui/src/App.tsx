// Composición de la UI: proveedores (i18n, branding), estado de ruta y selección de pantalla.
// La URL es el único estado: `interaction_id` por query, sin almacenamiento del navegador (solo la
// preferencia de idioma, ver i18n/preference.ts).
import { GuardianHttp } from "@josepanz/guardian-react";
import { useCallback, useMemo, useState } from "react";
import { AccountApi } from "./api/account";
import { GuardianApi } from "./api/client";
import { BrandingProvider } from "./branding/BrandingProvider";
import { I18nProvider } from "./i18n/I18nProvider";
import { interactionIdFrom, queryParam, resolveRoute } from "./router";
import { AccountScreen } from "./screens/AccountScreen";
import { ConsentScreen } from "./screens/ConsentScreen";
import { DeviceScreen } from "./screens/DeviceScreen";
import { EnrollScreen } from "./screens/EnrollScreen";
import { ErrorScreen } from "./screens/ErrorScreen";
import { LoginEntryScreen } from "./screens/LoginEntryScreen";
import { LoginScreen } from "./screens/LoginScreen";
import { TermsScreen } from "./screens/TermsScreen";
import { NoticeScreen } from "./screens/NoticeScreen";
import { LogoutScreen } from "./screens/LogoutScreen";
import { MfaScreen } from "./screens/MfaScreen";
import { RegisterScreen } from "./screens/RegisterScreen";
import { ResetScreen } from "./screens/ResetScreen";
import { VerifyEmailScreen } from "./screens/VerifyEmailScreen";

interface Location {
  readonly pathname: string;
  readonly search: string;
}

export function App(props: {
  readonly api?: GuardianApi;
  /** Cliente de "Mi cuenta" (inyectable en tests); por defecto, sesión BFF con `GuardianHttp`. */
  readonly accountApi?: AccountApi;
  readonly initial?: Location;
  /** Navegación de salida (inyectable en tests); por defecto, `location.assign`. */
  readonly go?: (url: string) => void;
}) {
  const api = useMemo(() => props.api ?? new GuardianApi(), [props.api]);
  const [location, setLocation] = useState<Location>(
    props.initial ?? { pathname: window.location.pathname, search: window.location.search },
  );
  const navigate = useCallback((path: string) => {
    const url = new URL(path, window.location.origin);
    // El idioma elegido viaja en la URL de pantalla en pantalla (el selector lo deja en `?lang=`).
    const lang = new URLSearchParams(window.location.search).get("lang");
    if (lang !== null && !url.searchParams.has("lang")) url.searchParams.set("lang", lang);
    window.history.pushState(null, "", `${url.pathname}${url.search}`);
    setLocation({ pathname: url.pathname, search: url.search });
  }, []);
  const { go: injectedGo } = props;
  const go = useCallback(
    (url: string) => {
      if (injectedGo === undefined) {
        window.location.assign(url);
      } else {
        injectedGo(url);
      }
    },
    [injectedGo],
  );

  const route = resolveRoute(location.pathname);
  const interactionId = interactionIdFrom(location.search);
  return (
    <I18nProvider search={location.search}>
      <BrandingProvider api={api}>
        <Screen
          route={route}
          interactionId={interactionId}
          search={location.search}
          api={api}
          navigate={navigate}
          go={go}
          accountApi={props.accountApi}
        />
      </BrandingProvider>
    </I18nProvider>
  );
}

function Screen(props: {
  readonly route: ReturnType<typeof resolveRoute>;
  readonly interactionId: string | undefined;
  readonly search: string;
  readonly api: GuardianApi;
  readonly navigate: (path: string) => void;
  readonly go: (url: string) => void;
  readonly accountApi: AccountApi | undefined;
}) {
  const { route, interactionId, api, navigate, go } = props;
  const tenant = queryParam(props.search, "tenant");
  const token = queryParam(props.search, "token");
  switch (route) {
    case "account":
      return (
        <AccountRoute
          search={props.search}
          go={go}
          {...(props.accountApi === undefined ? {} : { accountApi: props.accountApi })}
        />
      );
    case "login":
      return interactionId === undefined ? (
        <LoginEntryScreen />
      ) : (
        <LoginScreen api={api} interactionId={interactionId} navigate={navigate} go={go} />
      );
    case "consent":
      return interactionId === undefined ? (
        <ErrorScreen />
      ) : (
        <ConsentScreen api={api} interactionId={interactionId} navigate={navigate} go={go} />
      );
    case "terms":
      return interactionId === undefined ? (
        <ErrorScreen />
      ) : (
        <TermsScreen api={api} interactionId={interactionId} navigate={navigate} go={go} />
      );
    case "notice":
      return interactionId === undefined ? (
        <ErrorScreen />
      ) : (
        <NoticeScreen api={api} interactionId={interactionId} navigate={navigate} go={go} />
      );
    case "logout":
      return <LogoutScreen api={api} />;
    case "device":
      return <DeviceScreen api={api} search={props.search} navigate={navigate} />;
    case "reset":
      return <ResetScreen api={api} tenant={tenant} token={token} interactionId={interactionId} />;
    case "register":
      return <RegisterScreen api={api} tenant={tenant} interactionId={interactionId} />;
    case "verify-email":
      return (
        <VerifyEmailScreen api={api} tenant={tenant} token={token} interactionId={interactionId} />
      );
    case "mfa":
    case "stepup":
      return interactionId === undefined ? (
        <ErrorScreen />
      ) : (
        <MfaScreen
          api={api}
          interactionId={interactionId}
          stepUp={route === "stepup"}
          navigate={navigate}
          go={go}
        />
      );
    case "mfa-enroll":
      return interactionId === undefined ? (
        <ErrorScreen />
      ) : (
        <EnrollScreen api={api} interactionId={interactionId} navigate={navigate} go={go} />
      );
    case "error":
      return <ErrorScreen search={props.search} />;
  }
}

/** Cliente BFF por defecto de "Mi cuenta" (ver seed: `guardian-account`). */
const DEFAULT_ACCOUNT_CLIENT = "guardian-account";

function AccountRoute(props: {
  readonly search: string;
  readonly go: (url: string) => void;
  readonly accountApi?: AccountApi;
}) {
  const clientId = queryParam(props.search, "client_id") ?? DEFAULT_ACCOUNT_CLIENT;
  const { accountApi } = props;
  const api = useMemo(() => {
    if (accountApi !== undefined) return accountApi;
    // Cookies HttpOnly + CSRF + renovación contra el token endpoint; sin almacenamiento del navegador.
    const http = new GuardianHttp({ storage: null, refreshClientId: clientId });
    return new AccountApi((path, init) => http.fetch(path, init));
  }, [accountApi, clientId]);
  return (
    <AccountScreen
      api={api}
      clientId={clientId}
      go={props.go}
      loginFailed={new URLSearchParams(props.search).get("login") === "failed"}
    />
  );
}
