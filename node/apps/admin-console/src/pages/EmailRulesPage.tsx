// Rulesets de email del tenant (oleada 15a): listado con búsqueda y filtros, alta y acceso al
// detalle. Un ruleset es una lista allowlist/denylist de reglas que otros sistemas consultan por la
// API `POST /v1/email-rules/evaluate`. Los textos del servidor se muestran siempre como texto.
import { useState, type SyntheticEvent } from "react";
import { emailRuleset } from "../api/email-rules-models";
import { text } from "../api/forms";
import { query, tenantPath } from "../api/http";
import { page } from "../api/parse";
import {
  ActionStatus,
  Notice,
  Area,
  DataTable,
  Field,
  IncludeDeletedToggle,
  Section,
  Select,
  stateLabel,
} from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";
import { Tour } from "../tour/Tour";
import { EmailRuleFlows } from "./EmailRuleFlows";
import { EmailRulesetDetail } from "./EmailRulesetDetail";

export function EmailRulesPage() {
  const [open, setOpen] = useState<string | undefined>(undefined);
  // Aviso de lo hecho en el detalle (p. ej. eliminar): el detalle se cierra y la lista lo muestra.
  const [notice, setNotice] = useState<string | undefined>(undefined);
  if (open !== undefined) {
    return (
      <EmailRulesetDetail
        key={open}
        code={open}
        onBack={(message) => {
          setNotice(message);
          setOpen(undefined);
        }}
      />
    );
  }
  return (
    <RulesetList
      notice={notice}
      onOpen={(code) => {
        setNotice(undefined);
        setOpen(code);
      }}
    />
  );
}

function RulesetList(props: {
  readonly onOpen: (code: string) => void;
  readonly notice?: string | undefined;
}) {
  const { api, can, tenantId, operatingTenant } = useSession();
  const { t } = useI18n();
  const [q, setQ] = useState("");
  const [status, setStatus] = useState("");
  const [modeFilter, setModeFilter] = useState("");
  const [withDeleted, setWithDeleted] = useState(false);
  const list = useList(
    (c) =>
      api.get(
        tenantPath(
          tenantId,
          `/email-rulesets${query({ cursor: c, q, status, mode: modeFilter, includeDeleted: withDeleted })}`,
        ),
        page(emailRuleset),
      ),
    `email-rulesets:${tenantId}:${q}:${status}:${modeFilter}:${String(withDeleted)}`,
  );
  const action = useAction();

  async function create(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const description = text(data, "description");
    const ok = await action.run(async () => {
      await api.post(tenantPath(tenantId, "/email-rulesets"), {
        code: text(data, "code"),
        name: text(data, "name"),
        mode: text(data, "mode"),
        aliasPolicy: text(data, "aliasPolicy"),
        ...(description === "" ? {} : { description }),
      });
    }, t("emailRules.created"));
    if (ok) {
      form.reset();
      list.reload();
    }
  }

  const modes = [
    { value: "allowlist", label: t("emailRules.mode.allowlist") },
    { value: "denylist", label: t("emailRules.mode.denylist") },
  ];
  const all = { value: "", label: t("emailRules.filter.all") };

  return (
    <>
      <ActionStatus action={action} />
      <Notice message={props.notice} />
      <Section title={t("route.email-rules")} tour="emailrules-list">
        <Tour id="email-rules-list" />
        <div className="gd-filters">
          <Field
            label={t("emailRules.search")}
            name="q"
            type="search"
            value={q}
            maxLength={120}
            onChange={(e) => {
              setQ(e.target.value);
            }}
          />
          <Select
            label={t("emailRules.filter.status")}
            name="status"
            value={status}
            onChange={(e) => {
              setStatus(e.target.value);
            }}
            options={[
              all,
              { value: "active", label: t("emailRules.status.active") },
              { value: "suspended", label: t("emailRules.status.suspended") },
            ]}
          />
          <Select
            label={t("emailRules.filter.mode")}
            name="modeFilter"
            value={modeFilter}
            onChange={(e) => {
              setModeFilter(e.target.value);
            }}
            options={[all, ...modes]}
          />
        </div>
        <IncludeDeletedToggle checked={withDeleted} onChange={setWithDeleted} />
        <DataTable
          caption={t("emailRules.caption", { tenant: operatingTenant.name })}
          list={list}
          rowKey={(r) => r.id}
          columns={[
            { header: t("emailRules.col.code"), cell: (r) => <code>{r.code}</code> },
            { header: t("emailRules.col.name"), cell: (r) => r.name },
            {
              header: t("emailRules.col.mode"),
              cell: (r) =>
                t(
                  r.mode === "allowlist" ? "emailRules.mode.allowlist" : "emailRules.mode.denylist",
                ),
            },
            {
              header: t("emailRules.col.status"),
              cell: (r) =>
                r.deletedAt !== null
                  ? stateLabel(t, r.status, r.deletedAt)
                  : t(
                      r.status === "suspended"
                        ? "emailRules.status.suspended"
                        : "emailRules.status.active",
                    ),
            },
            { header: t("emailRules.col.version"), cell: (r) => String(r.version) },
            {
              header: t("emailRules.col.rules"),
              cell: (r) =>
                t("emailRules.rulesCount", { active: r.activeRuleCount, total: r.ruleCount }),
            },
            {
              header: t("emailRules.col.actions"),
              cell: (r) =>
                r.deletedAt === null ? (
                  <button
                    type="button"
                    className="gd-button gd-button--secondary"
                    onClick={() => {
                      props.onOpen(r.code);
                    }}
                  >
                    {t("emailRules.open", { code: r.code })}
                  </button>
                ) : (
                  can("email-rules:write") && (
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      disabled={action.busy}
                      onClick={() => {
                        void action
                          .run(async () => {
                            await api.post(
                              tenantPath(
                                tenantId,
                                `/email-rulesets/${encodeURIComponent(r.code)}/restore`,
                              ),
                            );
                          }, t("emailRules.rulesetRestored"))
                          .then(list.reload);
                      }}
                    >
                      {t("emailRules.restoreRuleset", { code: r.code })}
                    </button>
                  )
                ),
            },
          ]}
        />
      </Section>
      {can("email-rules:write") && (
        <Section title={t("emailRules.new")} tour="emailrules-new">
          <form
            onSubmit={(e) => {
              void create(e);
            }}
            noValidate
          >
            <Field
              label={t("emailRules.field.code")}
              name="code"
              hint={t("emailRules.field.codeHint")}
              help={t("help.emailRules.code")}
              maxLength={64}
              required
            />
            <Field label={t("emailRules.field.name")} name="name" maxLength={120} required />
            <Area label={t("emailRules.field.description")} name="description" maxLength={500} />
            <Select
              label={t("emailRules.field.mode")}
              help={t("help.emailRules.mode")}
              name="mode"
              options={modes}
            />
            <Select
              label={t("emailRules.field.aliasPolicy")}
              help={t("help.emailRules.alias")}
              name="aliasPolicy"
              defaultValue="allow"
              options={[
                { value: "allow", label: t("emailRules.alias.allow") },
                { value: "deny", label: t("emailRules.alias.deny") },
              ]}
            />
            <p className="gd-hint">{t("emailRules.alias.hint")}</p>
            <button className="gd-button" type="submit" disabled={action.busy}>
              {t("emailRules.create")}
            </button>
          </form>
        </Section>
      )}
      <EmailRuleFlows />
    </>
  );
}
