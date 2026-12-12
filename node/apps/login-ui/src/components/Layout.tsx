// Marco común de las pantallas. Accesibilidad: enlace "ir al contenido", landmark `<main>`,
// y el `<h1>` recibe el foco al montar cada pantalla (los lectores anuncian el cambio de vista).
import { useEffect, useRef, type ReactNode } from "react";
import { useBranding } from "../branding/BrandingProvider";
import { useI18n } from "../i18n/I18nProvider";

export function Layout(props: {
  readonly title: string;
  readonly wide?: boolean;
  readonly children: ReactNode;
}) {
  const { t } = useI18n();
  const { logoUrl, name } = useBranding();
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    heading.current?.focus();
    document.title = props.title;
  }, [props.title]);
  return (
    <>
      <a className="skip-link" href="#main">
        {t("app.skip")}
      </a>
      <main id="main" className={props.wide === true ? "card wide" : "card"}>
        {logoUrl !== undefined && <img className="logo" src={logoUrl} alt={name ?? ""} />}
        <h1 ref={heading} tabIndex={-1}>
          {props.title}
        </h1>
        {props.children}
      </main>
      <footer className="footer">{t("footer.default")}</footer>
    </>
  );
}
