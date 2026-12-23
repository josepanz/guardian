// /login sin `interaction_id` (alguien escribió la URL o venció el marcador): en vez del error
// genérico explica cómo empezar. El único destino ofrecido es "Mi cuenta" de este mismo origen
// (ruta fija, sin parámetros del query: no hay forma de usarlo como open redirect).
import { Layout } from "../components/Layout";
import { useI18n } from "../i18n/I18nProvider";
import { screenLink } from "../links";

export function LoginEntryScreen() {
  const { t, lang } = useI18n();
  return (
    <Layout screen="login" title={t("login.entry.title")}>
      <p>{t("login.entry.body")}</p>
      <div className="gd-actions">
        <a className="gd-button" href={screenLink("/account", { lang })}>
          {t("login.entry.account")}
        </a>
      </div>
    </Layout>
  );
}
