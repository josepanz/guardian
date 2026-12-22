// Documentos legales del tenant (términos de servicio y política de privacidad). Cada cambio es una
// VERSIÓN NUEVA: publicar no borra ni edita las anteriores (son la evidencia de lo que cada persona
// aceptó). Una versión obligatoria vigente se exige en el login a quien todavía no la aceptó. Acá se
// publica (con confirmación MFA), se ven conteos agregados por versión y, con permisos propios, quién
// aceptó (`legal:users`) y el CSV (`legal:export`).
import { useState, type SyntheticEvent } from "react";
import { text } from "../api/forms";
import { query, tenantPath } from "../api/http";
import { legalAcceptance, legalDocument, type LegalDocument } from "../api/models";
import { page } from "../api/parse";
import { downloadText } from "../components/ExportCsvButton";
import {
  ActionStatus,
  Area,
  Check,
  ConfirmButton,
  DataTable,
  Field,
  IncludeDeletedToggle,
  Section,
  Select,
} from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useI18n } from "../i18n/I18nProvider";
import type { MessageKey } from "../i18n";
import { useSession } from "../state/session";
import { Tour } from "../tour/Tour";

const TYPES = ["terms", "privacy"] as const;
const LANGS = ["es", "en", "pt"] as const;

const TYPE_LABEL: Readonly<Record<string, MessageKey>> = {
  terms: "legal.type.terms",
  privacy: "legal.type.privacy",
};

/** `{ es: { url, text } ... }` desde el formulario; solo los idiomas con algo cargado. */
function contentOf(data: FormData): Record<string, { url?: string; text?: string }> {
  const out: Record<string, { url?: string; text?: string }> = {};
  for (const lang of LANGS) {
    const url = text(data, `url-${lang}`);
    const body = text(data, `text-${lang}`);
    if (url !== "" || body !== "") {
      out[lang] = { ...(url === "" ? {} : { url }), ...(body === "" ? {} : { text: body }) };
    }
  }
  return out;
}

function LegalAcceptances(props: { readonly document: LegalDocument }) {
  const { api, tenantId } = useSession();
  const { t, when } = useI18n();
  const { document: doc } = props;
  const base = tenantPath(tenantId, `/legal/documents/${encodeURIComponent(doc.id)}/acceptances`);
  const list = useList(
    (c) => api.get(`${base}${query({ cursor: c })}`, page(legalAcceptance)),
    `legal-acceptances:${doc.id}`,
  );
  return (
    <Section
      title={t("legal.acceptancesTitle", { version: String(doc.version) })}
      tour="legal-acceptances"
    >
      <DataTable
        caption={t("legal.acceptancesCaption", { version: String(doc.version) })}
        list={list}
        rowKey={(a) => a.userId}
        columns={[
          { header: t("legal.col.person"), cell: (a) => a.email },
          { header: t("legal.col.acceptedAt"), cell: (a) => when(a.acceptedAt) },
          {
            header: t("legal.col.via"),
            cell: (a) => t(a.via === "register" ? "legal.via.register" : "legal.via.login"),
          },
        ]}
      />
    </Section>
  );
}

export function LegalPage() {
  const { api, can, tenantId, operatingTenant } = useSession();
  const { t, when } = useI18n();
  const [withDeleted, setWithDeleted] = useState(false);
  const list = useList(
    (c) =>
      api.get(
        tenantPath(
          tenantId,
          `/legal/documents${query({ cursor: c, includeDeleted: withDeleted })}`,
        ),
        page(legalDocument),
      ),
    `legal:${tenantId}:${String(withDeleted)}`,
  );
  const [selected, setSelected] = useState<LegalDocument | undefined>(undefined);
  const action = useAction();
  const base = (id: string): string =>
    tenantPath(tenantId, `/legal/documents/${encodeURIComponent(id)}`);
  const reload = (): void => {
    list.reload();
  };

  async function publish(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const from = text(data, "effectiveFrom");
    const ok = await action.run(async () => {
      await api.post(tenantPath(tenantId, "/legal/documents"), {
        type: text(data, "type"),
        required: data.get("required") === "on",
        ...(from === "" ? {} : { effectiveFrom: new Date(from).toISOString() }),
        content: contentOf(data),
      });
    }, t("legal.published"));
    if (ok) {
      form.reset();
      reload();
    }
  }

  function exportCsv(doc: LegalDocument): void {
    void action.run(async () => {
      const csv = await api.getText(`${base(doc.id)}/acceptances/export`);
      downloadText(`legal-${doc.type}-v${String(doc.version)}-acceptances.csv`, csv);
    }, t("legal.exported"));
  }

  return (
    <>
      <ActionStatus action={action} />
      <Tour id="legal" />
      <Section title={t("route.legal")} tour="legal-list">
        <p className="gd-hint">{t("legal.intro")}</p>
        <IncludeDeletedToggle checked={withDeleted} onChange={setWithDeleted} />
        <DataTable
          caption={t("legal.caption", { tenant: operatingTenant.name })}
          list={list}
          rowKey={(d) => d.id}
          columns={[
            {
              header: t("legal.col.type"),
              cell: (d) => t(TYPE_LABEL[d.type] ?? "legal.type.terms"),
            },
            { header: t("legal.col.version"), cell: (d) => d.version },
            {
              header: t("legal.col.required"),
              cell: (d) => t(d.required ? "legal.required.yes" : "legal.required.no"),
            },
            { header: t("legal.col.effectiveFrom"), cell: (d) => when(d.effectiveFrom) },
            {
              header: t("legal.col.state"),
              cell: (d) =>
                d.state === "current" || d.state === "scheduled" || d.state === "superseded"
                  ? t(`legal.state.${d.state}`)
                  : t("common.deleted"),
            },
            { header: t("legal.col.accepted"), cell: (d) => d.acceptedCount },
            {
              header: t("legal.col.actions"),
              cell: (d) => (
                <span className="gd-row-actions">
                  {can("legal:users") && d.deletedAt === null && (
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      onClick={() => {
                        setSelected(d);
                      }}
                    >
                      {t("legal.viewAcceptances", { version: String(d.version) })}
                    </button>
                  )}
                  {can("legal:export") && (
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      disabled={action.busy}
                      onClick={() => {
                        exportCsv(d);
                      }}
                    >
                      {t("legal.exportCsv", { version: String(d.version) })}
                    </button>
                  )}
                  {can("legal:delete") && d.deletedAt === null && (
                    <ConfirmButton
                      label={t("legal.deleteLabel", { version: String(d.version) })}
                      onConfirm={() => {
                        void action
                          .run(async () => {
                            await api.delete(base(d.id));
                          }, t("legal.deleted"))
                          .then(() => {
                            if (selected?.id === d.id) setSelected(undefined);
                            reload();
                          });
                      }}
                    />
                  )}
                  {can("legal:delete") && d.deletedAt !== null && (
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      disabled={action.busy}
                      onClick={() => {
                        void action
                          .run(async () => {
                            await api.post(`${base(d.id)}/restore`);
                          }, t("legal.restored"))
                          .then(reload);
                      }}
                    >
                      {t("legal.restoreLabel", { version: String(d.version) })}
                    </button>
                  )}
                </span>
              ),
            },
          ]}
        />
      </Section>
      {selected !== undefined && can("legal:users") && <LegalAcceptances document={selected} />}
      {can("legal:create") && (
        <Section title={t("legal.new")} tour="legal-publish">
          <p className="gd-hint">{t("legal.newHint")}</p>
          <form
            onSubmit={(e) => {
              void publish(e);
            }}
            noValidate
          >
            <Select
              label={t("legal.field.type")}
              name="type"
              help={t("help.legal.type")}
              options={TYPES.map((v) => ({
                value: v,
                label: t(TYPE_LABEL[v] ?? "legal.type.terms"),
              }))}
            />
            <Check
              label={t("legal.field.required")}
              name="required"
              defaultChecked
              help={t("help.legal.required")}
            />
            <Field
              label={t("legal.field.effectiveFrom")}
              name="effectiveFrom"
              type="datetime-local"
              hint={t("legal.field.effectiveFromHint")}
              help={t("help.legal.effective")}
            />
            {LANGS.map((lang) => (
              <fieldset className="gd-fieldset" key={lang}>
                <legend>{t(`legal.lang.${lang}`)}</legend>
                <Field
                  label={t("legal.field.url", { lang: lang.toUpperCase() })}
                  name={`url-${lang}`}
                  type="url"
                  maxLength={2048}
                  hint={t("legal.field.urlHint")}
                  help={t("help.legal.content")}
                />
                <Area
                  label={t("legal.field.text", { lang: lang.toUpperCase() })}
                  name={`text-${lang}`}
                  rows={3}
                  maxLength={2000}
                />
              </fieldset>
            ))}
            <button className="gd-button" type="submit" disabled={action.busy}>
              {t("legal.publish")}
            </button>
          </form>
        </Section>
      )}
    </>
  );
}
