// Reglas de mapeo de una fuente de identidad: traducen atributos del usuario externo (grupos,
// departamento...) a un rol del tenant o a un claim. Todas las reglas que coinciden se aplican y se
// resincronizan en cada login. El servidor rechaza roles privilegiados, claims reservados (sub, iss, aud,
// exp, iat, nbf, jti, scope, cnf, tenant...) y claims fuera de su allowlist; las regex corren con RE2.
// Crear o cambiar una regla decide qué privilegios obtiene un usuario externo: exige step-up.
import { useState, type SyntheticEvent } from "react";
import { text } from "../api/forms";
import { mapRule, type IdentitySource } from "../api/models";
import { page } from "../api/parse";
import { query, tenantPath } from "../api/http";
import {
  ActionStatus,
  ConfirmButton,
  DataTable,
  Field,
  IncludeDeletedToggle,
  LifecycleActions,
  Section,
  Select,
  StateBadge,
} from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";

const OPERATORS = ["equals", "suffix", "glob", "regex"] as const;

export function MapRulesPanel(props: { readonly source: IdentitySource }) {
  const { api, can, tenantId } = useSession();
  const { source } = props;
  const { t } = useI18n();
  const [withDeleted, setWithDeleted] = useState(false);
  const [action, setAction] = useState<"assign_role" | "add_claim">("assign_role");
  const root = tenantPath(tenantId, `/identity-sources/${encodeURIComponent(source.id)}/map-rules`);
  const list = useList(
    (c) => api.get(`${root}${query({ cursor: c, includeDeleted: withDeleted })}`, page(mapRule)),
    `map-rules:${source.id}:${String(withDeleted)}`,
  );
  const run = useAction();
  const reload = (): void => {
    list.reload();
  };

  async function create(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const claim = action === "add_claim";
    const ok = await run.run(async () => {
      await api.post(root, {
        attribute: text(data, "attribute"),
        operator: text(data, "operator"),
        pattern: text(data, "pattern"),
        action,
        target: text(data, "target"),
        ...(claim ? { claimValue: text(data, "claimValue") } : {}),
      });
    }, t("mapRules.created"));
    if (ok) {
      form.reset();
      reload();
    }
  }

  return (
    <Section title={t("mapRules.title", { name: source.name })}>
      <ActionStatus action={run} />
      <IncludeDeletedToggle checked={withDeleted} onChange={setWithDeleted} />
      <DataTable
        caption={t("mapRules.title", { name: source.name })}
        list={list}
        rowKey={(r) => r.id}
        columns={[
          { header: t("mapRules.attribute"), cell: (r) => <code>{r.attribute}</code> },
          { header: t("mapRules.operator"), cell: (r) => r.operator },
          { header: t("mapRules.pattern"), cell: (r) => <code>{r.pattern}</code> },
          {
            header: t("mapRules.effect"),
            cell: (r) =>
              r.action === "assign_role"
                ? t("mapRules.effect.role", { target: r.target })
                : t("mapRules.effect.claim", { target: r.target, value: r.claimValue ?? "" }),
          },
          {
            header: t("mapRules.status"),
            cell: (r) => <StateBadge status={r.status} deletedAt={r.deletedAt} />,
          },
          {
            header: t("mapRules.actions"),
            cell: (r) => (
              <span className="gd-row-actions">
                <LifecycleActions
                  name={t("mapRules.ruleName", { attribute: r.attribute })}
                  status={r.status}
                  deletedAt={r.deletedAt}
                  inactive="disabled"
                  canUpdate={can("identity-sources:update")}
                  busy={run.busy}
                  onStatus={(status) => {
                    void run
                      .run(
                        async () => {
                          await api.patch(`${root}/${encodeURIComponent(r.id)}`, { status });
                        },
                        status === "active" ? t("mapRules.activated") : t("mapRules.deactivated"),
                      )
                      .then(reload);
                  }}
                  onRestore={() => {
                    void run
                      .run(async () => {
                        await api.post(`${root}/${encodeURIComponent(r.id)}/restore`);
                      }, t("mapRules.restored"))
                      .then(reload);
                  }}
                />
                {r.deletedAt === null && can("identity-sources:update") && (
                  <ConfirmButton
                    label={t("mapRules.delete", { attribute: r.attribute })}
                    onConfirm={() => {
                      void run
                        .run(async () => {
                          await api.delete(`${root}/${encodeURIComponent(r.id)}`);
                        }, t("mapRules.deleted"))
                        .then(reload);
                    }}
                  />
                )}
              </span>
            ),
          },
        ]}
      />
      {can("identity-sources:update") && (
        <form
          onSubmit={(e) => {
            void create(e);
          }}
          noValidate
        >
          <Field
            label={t("mapRules.sourceAttribute")}
            name="attribute"
            hint={t("mapRules.sourceAttributeHint")}
            required
          />
          <Select
            label={t("mapRules.operator")}
            name="operator"
            options={OPERATORS.map((o) => ({ value: o, label: o }))}
          />
          <Field label={t("mapRules.pattern")} name="pattern" required />
          <Select
            label={t("mapRules.effect")}
            name="action"
            value={action}
            onChange={(e) => {
              setAction(e.target.value === "add_claim" ? "add_claim" : "assign_role");
            }}
            options={[
              { value: "assign_role", label: t("mapRules.action.role") },
              { value: "add_claim", label: t("mapRules.action.claim") },
            ]}
          />
          <Field
            label={action === "assign_role" ? t("mapRules.roleId") : t("mapRules.claimName")}
            name="target"
            required
          />
          {action === "add_claim" && (
            <Field label={t("mapRules.claimValue")} name="claimValue" required />
          )}
          <button className="gd-button" type="submit" disabled={run.busy}>
            {t("mapRules.create")}
          </button>
        </form>
      )}
    </Section>
  );
}
