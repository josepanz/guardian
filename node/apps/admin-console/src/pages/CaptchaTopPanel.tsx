// "Orígenes con más fallos": agrupa en el servidor los eventos fallidos por IP, User-Agent o hash de
// IP del día, con los mismos filtros del log, y permite filtrar el log por uno de ellos.
import { useState } from "react";
import { query } from "../api/http";
import { Alert, Section, Select, Skeleton, TableScroll } from "../components/ui";
import { useResource } from "../hooks/useResource";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";
import { TOP_FIELDS, topItems, type TopField } from "./captcha-site-model";

export function CaptchaTopPanel(props: {
  /** Ruta de los eventos del sitio. */
  readonly path: string;
  /** Filtros activos del log; el resultado se fuerza a fallidos. */
  readonly params: () => Readonly<Record<string, string | undefined>>;
  /** Cambia cuando cambian los filtros. */
  readonly cacheKey: string;
  readonly onPick: (by: "ip" | "userAgent", value: string) => void;
}) {
  const { api } = useSession();
  const { t, num } = useI18n();
  const [by, setBy] = useState<TopField>("ip");
  const top = useResource(`top:${by}:${props.cacheKey}`, (signal) =>
    api.get(
      `${props.path}/top${query({ ...props.params(), outcome: "failed", by, limit: "10" })}`,
      topItems,
      signal,
    ),
  );

  return (
    <Section title={t("captchaSite.top.title")}>
      <div className="gd-toolbar">
        <Select
          label={t("captchaSite.top.by")}
          value={by}
          options={TOP_FIELDS.map((f) => ({ value: f, label: t(`captchaSite.top.by.${f}`) }))}
          onChange={(e) => {
            setBy(e.target.value as TopField);
          }}
        />
      </div>
      <Alert message={top.error} />
      {top.loading && <Skeleton />}
      {top.data?.length === 0 && <p className="gd-hint">{t("captchaSite.top.empty")}</p>}
      {top.data !== undefined && top.data.length > 0 && (
        <TableScroll>
          <table className="gd-table gd-table--narrow">
            <caption>{t(`captchaSite.top.by.${by}`)}</caption>
            <thead>
              <tr>
                <th scope="col">{t("captchaSite.top.value")}</th>
                <th scope="col" className="gd-num">
                  {t("captchaSite.top.count")}
                </th>
                {by !== "ipH" && <th scope="col">{t("captchaSite.events.col.actions")}</th>}
              </tr>
            </thead>
            <tbody>
              {top.data.map((item) => (
                <tr key={item.value}>
                  <td>
                    <code>{item.value}</code>
                  </td>
                  <td className="gd-num">{num(item.count)}</td>
                  {by !== "ipH" && (
                    <td>
                      <button
                        type="button"
                        className="gd-button gd-button--secondary"
                        aria-label={t("captchaSite.top.filter", { value: item.value })}
                        onClick={() => {
                          props.onPick(by, item.value);
                        }}
                      >
                        {t("captchaSite.top.filterShort")}
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </TableScroll>
      )}
    </Section>
  );
}
