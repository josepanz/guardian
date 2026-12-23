// Marco común de las pantallas. Contrato público de theming (docs/THEMING.md): la raíz de cada
// pantalla es `.gd-page[data-gd-screen="<screenId>"]` y todo lo visible usa clases `gd-*` estables.
// Accesibilidad: enlace "ir al contenido", landmark `<main>`, y el `<h1>` recibe el foco al montar
// cada pantalla (los lectores anuncian el cambio de vista). Los overrides `screens.<screenId>` del
// branding se aplican sobre la raíz de la pantalla (variables CSS por CSSOM, nunca estilos en línea).
import { useEffect, useLayoutEffect, useRef, type ReactNode } from "react";
import { useBranding } from "../branding/BrandingProvider";
import { useI18n } from "../i18n/I18nProvider";
import type { ScreenId } from "../branding/screens";
import { LanguageSelect } from "./LanguageSelect";

export function Layout(props: {
  readonly title: string;
  readonly screen: ScreenId;
  readonly wide?: boolean;
  readonly children: ReactNode;
}) {
  const { t } = useI18n();
  const { logoUrl, name, enterScreen, applyTo } = useBranding();
  const page = useRef<HTMLDivElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const { screen } = props;
  useEffect(() => {
    heading.current?.focus();
    document.title = props.title;
  }, [props.title]);
  useEffect(() => enterScreen(screen), [enterScreen, screen]);
  useLayoutEffect(() => {
    if (page.current !== null) applyTo(page.current, screen);
  }, [applyTo, screen]);
  return (
    <div ref={page} className="gd-page" data-gd-screen={screen}>
      <a className="gd-skip-link" href="#main">
        {t("app.skip")}
      </a>
      <LanguageSelect />
      <main id="main" className={props.wide === true ? "gd-card gd-card--wide" : "gd-card"}>
        {logoUrl !== undefined && <img className="gd-logo" src={logoUrl} alt={name ?? ""} />}
        <h1 className="gd-title" ref={heading} tabIndex={-1}>
          {props.title}
        </h1>
        {props.children}
      </main>
      <footer className="gd-footer">{t("footer.default")}</footer>
    </div>
  );
}
