// Composición de la UI: proveedores (i18n, branding), estado de ruta y selección de pantalla.
// La URL es el único estado: `interaction_id` por query, sin almacenamiento del navegador.
import { useCallback, useMemo, useState } from "react";
import { GuardianApi } from "./api/client";
import { BrandingProvider } from "./branding/BrandingProvider";
import { I18nProvider } from "./i18n/I18nProvider";
import { interactionIdFrom, queryParam, resolveRoute } from "./router";
import { ConsentScreen } from "./screens/ConsentScreen";
import { EnrollScreen } from "./screens/EnrollScreen";
import { ErrorScreen } from "./screens/ErrorScreen";
import { LoginScreen } from "./screens/LoginScreen";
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
}) {
  const { route, interactionId, api, navigate, go } = props;
  const tenant = queryParam(props.search, "tenant");
  const token = queryParam(props.search, "token");
  switch (route) {
    case "login":
      return interactionId === undefined ? (
        <ErrorScreen />
      ) : (
        <LoginScreen api={api} interactionId={interactionId} navigate={navigate} go={go} />
      );
    case "consent":
      return interactionId === undefined ? (
        <ErrorScreen />
      ) : (
        <ConsentScreen api={api} interactionId={interactionId} go={go} />
      );
    case "logout":
      return <LogoutScreen api={api} />;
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
