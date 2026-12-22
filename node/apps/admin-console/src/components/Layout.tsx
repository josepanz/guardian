// Marco de la consola. Contrato público de theming (docs/THEMING.md): la raíz es
// `.gd-shell[data-gd-screen="admin-<pantalla>"]` y todo lo visible usa clases `gd-*` estables; los
// overrides `screens.<screenId>` del branding de plataforma se aplican sobre esa raíz (variables CSS
// por CSSOM, sin estilos en línea). Menú según permisos, selector de tenant, aviso de step-up y
// cierre de sesión. Accesibilidad: enlace "ir al contenido", landmarks, y el `<h1>` recibe el foco
// en cada pantalla.
import { useEffect, useId, useLayoutEffect, useRef, type ReactNode } from "react";
import { useBranding } from "../branding/BrandingBoundary";
import { LANGS, LANG_NAMES, isLang } from "../i18n";
import { useI18n } from "../i18n/I18nProvider";
import { ROUTES, type RouteName } from "../router";
import { useSession } from "../state/session";

export function Layout(props: {
  readonly route: RouteName;
  readonly title: string;
  readonly navigate: (path: string) => void;
  readonly children: ReactNode;
}) {
  const { me, can, stepUp, reauthenticate, logout, tenantId, operatingTenant } = useSession();
  const { applyTo } = useBranding();
  const { lang, setLang, t } = useI18n();
  const langId = useId();
  const shell = useRef<HTMLDivElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  // La configuración por sitio vive bajo la pantalla `admin-captcha` (mismo theming y menú).
  const navRoute = props.route === "captcha-config" ? "captcha" : props.route;
  const screenId = ROUTES.find((r) => r.name === navRoute)?.screenId ?? "admin-home";
  useEffect(() => {
    heading.current?.focus();
    document.title = `${props.title} · Guardian`;
  }, [props.title]);
  useLayoutEffect(() => {
    if (shell.current !== null) applyTo(shell.current, screenId);
  }, [applyTo, screenId]);
  return (
    <div ref={shell} className="gd-shell" data-gd-screen={screenId}>
      <a className="gd-skip-link" href="#main">
        {t("app.skip")}
      </a>
      <header className="gd-topbar">
        <strong>{t("app.name")}</strong>
        <span className="gd-who">
          {me.email}
          {tenantId !== me.tenant.id &&
            t("app.operatingOn", { tenant: `${operatingTenant.name} (${operatingTenant.slug})` })}
        </span>
        <div className="gd-field gd-lang">
          <label htmlFor={langId}>{t("lang.label")}</label>
          <select
            id={langId}
            className="gd-select"
            value={lang}
            onChange={(e) => {
              if (isLang(e.target.value)) setLang(e.target.value);
            }}
          >
            {LANGS.map((l) => (
              <option key={l} value={l} lang={l}>
                {LANG_NAMES[l]}
              </option>
            ))}
          </select>
        </div>
        <button
          type="button"
          className="gd-button gd-button--secondary"
          onClick={() => {
            void logout();
          }}
        >
          {t("app.logout")}
        </button>
      </header>
      <nav className="gd-nav" aria-label={t("app.nav")}>
        <ul>
          {ROUTES.filter((r) => r.permission === undefined || can(r.permission)).map((r) => (
            <li key={r.name}>
              <a
                href={r.path}
                aria-current={navRoute === r.name ? "page" : undefined}
                onClick={(e) => {
                  e.preventDefault();
                  props.navigate(r.path);
                }}
              >
                {t(r.titleKey)}
              </a>
            </li>
          ))}
        </ul>
      </nav>
      <main id="main" className="gd-main">
        {stepUp !== undefined && (
          <section aria-label={t("app.stepUp.label")} className="gd-stepup">
            <p>{t("app.stepUp.text")}</p>
            <button className="gd-button" type="button" onClick={reauthenticate}>
              {t("app.stepUp.button")}
            </button>
          </section>
        )}
        <h1 className="gd-title" ref={heading} tabIndex={-1}>
          {props.title}
        </h1>
        {props.children}
      </main>
    </div>
  );
}
