// Composición de la consola: sesión BFF (cookies HttpOnly, CSRF automático), router y pantallas. La
// URL es el único estado de navegación; ningún token ni dato pasa por el almacenamiento del
// navegador. Cada pantalla se muestra solo si el usuario tiene el permiso (la autoridad es el
// servidor: sin permiso la API responde 403 y la pantalla lo informa).
import { GuardianHttp } from "@josepanz/guardian-react";
import { useCallback, useMemo, useState, type ReactNode } from "react";
import { ConsoleApi } from "./api/http";
import { BrandingBoundary } from "./branding/BrandingBoundary";
import { Layout } from "./components/Layout";
import { I18nProvider, useI18n } from "./i18n/I18nProvider";
import { ApprovalsPage } from "./pages/ApprovalsPage";
import { AuditPage } from "./pages/AuditPage";
import { BrandingPage } from "./pages/BrandingPage";
import { CaptchaConfigPage } from "./pages/CaptchaConfigPage";
import { CaptchaPage } from "./pages/CaptchaPage";
import { ClientsPage } from "./pages/ClientsPage";
import { ConsumersPage } from "./pages/ConsumersPage";
import { DataAuditPage } from "./pages/DataAuditPage";
import { HomePage } from "./pages/HomePage";
import { LoginPolicyPage } from "./pages/LoginPolicyPage";
import { MaintenancePage } from "./pages/MaintenancePage";
import { MasterKeysPage } from "./pages/MasterKeysPage";
import { OAuthClientsPage } from "./pages/OAuthClientsPage";
import { ProvidersPage } from "./pages/ProvidersPage";
import { RolesPage } from "./pages/RolesPage";
import { SigningKeysPage } from "./pages/SigningKeysPage";
import { SourcesPage } from "./pages/SourcesPage";
import { TenantsPage } from "./pages/TenantsPage";
import { TrustedIssuersPage } from "./pages/TrustedIssuersPage";
import { UsersPage } from "./pages/UsersPage";
import { EmailRulesPage } from "./pages/EmailRulesPage";
import { AttributesPage } from "./pages/AttributesPage";
import { LegalPage } from "./pages/LegalPage";
import { ResourcesPage } from "./pages/ResourcesPage";
import { WebhooksPage } from "./pages/WebhooksPage";
import { ROUTES, captchaConfigSiteId, resolveRoute, type RouteName } from "./router";
import { SessionProvider, useSession } from "./state/session";
import { TourProvider } from "./tour/Tour";

/** Cliente BFF de la consola (ver seed: `guardian-console`). */
export const CONSOLE_CLIENT = "guardian-console";

interface Location {
  readonly pathname: string;
  readonly search: string;
}

export function App(props: {
  readonly api?: ConsoleApi;
  readonly initial?: Location;
  /** Navegación de salida (inyectable en tests); por defecto, `location.assign`. */
  readonly go?: (url: string) => void;
}) {
  const api = useMemo(() => {
    if (props.api !== undefined) return props.api;
    // Cookies HttpOnly + CSRF + renovación contra el token endpoint; sin almacenamiento del navegador.
    const http = new GuardianHttp({ storage: null, refreshClientId: CONSOLE_CLIENT });
    return new ConsoleApi((path, init) => http.fetch(path, init));
  }, [props.api]);
  const [location, setLocation] = useState<Location>(
    props.initial ?? { pathname: window.location.pathname, search: window.location.search },
  );
  const navigate = useCallback((path: string) => {
    window.history.pushState(null, "", path);
    const [pathname = path, search = ""] = path.split("?");
    setLocation({ pathname, search: search === "" ? "" : `?${search}` });
  }, []);
  const { go: injectedGo } = props;
  const go = useCallback(
    (url: string) => {
      if (injectedGo === undefined) window.location.assign(url);
      else injectedGo(url);
    },
    [injectedGo],
  );
  return (
    <I18nProvider>
      <BrandingBoundary api={api}>
        <SessionProvider
          api={api}
          clientId={CONSOLE_CLIENT}
          go={go}
          loginFailed={new URLSearchParams(location.search).get("login") === "failed"}
        >
          <TourProvider>
            <Routes location={location} navigate={navigate} />
          </TourProvider>
        </SessionProvider>
      </BrandingBoundary>
    </I18nProvider>
  );
}

function Routes(props: { readonly location: Location; readonly navigate: (path: string) => void }) {
  const { can } = useSession();
  const { t } = useI18n();
  const route = resolveRoute(props.location.pathname);
  // La configuración por sitio es una ruta dinámica: comparte el permiso de lectura de `captcha`.
  const def = ROUTES.find((r) => r.name === (route === "captcha-config" ? "captcha" : route));
  const titleKey =
    route === "captcha-config" ? "captchaCfg.title" : (def?.titleKey ?? "app.notFound");
  const allowed = def !== undefined && (def.permission === undefined || can(def.permission));
  return (
    <Layout route={route} title={t(titleKey)} navigate={props.navigate}>
      {allowed ? (
        <Screen
          route={route}
          pathname={props.location.pathname}
          search={props.location.search}
          navigate={props.navigate}
        />
      ) : (
        <p>{def === undefined ? t("app.screenMissing") : t("app.forbidden")}</p>
      )}
    </Layout>
  );
}

function Screen(props: {
  readonly route: RouteName;
  readonly pathname: string;
  readonly search: string;
  readonly navigate: (path: string) => void;
}): ReactNode {
  switch (props.route) {
    case "home":
      return <HomePage />;
    case "tenants":
      return <TenantsPage />;
    case "users":
      return <UsersPage />;
    case "roles":
      return <RolesPage />;
    case "clients":
      return <ClientsPage />;
    case "oauth-clients":
      return <OAuthClientsPage />;
    case "trusted-issuers":
      return <TrustedIssuersPage />;
    case "webhooks":
      return <WebhooksPage />;
    case "email-rules":
      return <EmailRulesPage />;
    case "resources":
      return <ResourcesPage />;
    case "legal":
      return <LegalPage />;
    case "attributes":
      return <AttributesPage />;
    case "consumers":
      return <ConsumersPage />;
    case "sources":
      return <SourcesPage />;
    case "captcha":
      return <CaptchaPage navigate={props.navigate} />;
    case "captcha-config":
      return (
        <CaptchaConfigPage
          key={props.pathname}
          siteId={captchaConfigSiteId(props.pathname) ?? ""}
          navigate={props.navigate}
        />
      );
    case "providers":
      return <ProvidersPage />;
    case "master-keys":
      return <MasterKeysPage />;
    case "signing-keys":
      return <SigningKeysPage />;
    case "maintenance":
      return <MaintenancePage />;
    case "audit":
      return <AuditPage navigate={props.navigate} />;
    case "data-audit":
      return <DataAuditPage search={props.search} />;
    case "login-policy":
      return <LoginPolicyPage />;
    case "branding":
      return <BrandingPage />;
    case "approvals":
      return <ApprovalsPage />;
    case "not-found":
      return null;
  }
}
