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
  stateLabel,
} from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useSession } from "../state/session";

const OPERATORS = ["equals", "suffix", "glob", "regex"] as const;

export function MapRulesPanel(props: { readonly source: IdentitySource }) {
  const { api, can, tenantId } = useSession();
  const { source } = props;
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
    }, "Regla creada.");
    if (ok) {
      form.reset();
      reload();
    }
  }

  return (
    <Section title={`Reglas de mapeo de ${source.name}`}>
      <ActionStatus action={run} />
      <IncludeDeletedToggle checked={withDeleted} onChange={setWithDeleted} />
      <DataTable
        caption={`Reglas de mapeo de ${source.name}`}
        list={list}
        rowKey={(r) => r.id}
        columns={[
          { header: "Atributo", cell: (r) => <code>{r.attribute}</code> },
          { header: "Operador", cell: (r) => r.operator },
          { header: "Patrón", cell: (r) => <code>{r.pattern}</code> },
          {
            header: "Efecto",
            cell: (r) =>
              r.action === "assign_role"
                ? `asigna el rol ${r.target}`
                : `agrega el claim ${r.target}=${r.claimValue ?? ""}`,
          },
          { header: "Estado", cell: (r) => stateLabel(r.status, r.deletedAt) },
          {
            header: "Acciones",
            cell: (r) => (
              <span className="gd-row-actions">
                <LifecycleActions
                  name={`regla ${r.attribute}`}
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
                        status === "active" ? "Regla activada." : "Regla inactivada.",
                      )
                      .then(reload);
                  }}
                  onRestore={() => {
                    void run
                      .run(async () => {
                        await api.post(`${root}/${encodeURIComponent(r.id)}/restore`);
                      }, "Regla restaurada: queda inactiva.")
                      .then(reload);
                  }}
                />
                {r.deletedAt === null && can("identity-sources:update") && (
                  <ConfirmButton
                    label={`Eliminar regla ${r.attribute}`}
                    onConfirm={() => {
                      void run
                        .run(async () => {
                          await api.delete(`${root}/${encodeURIComponent(r.id)}`);
                        }, "Regla eliminada.")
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
            label="Atributo de la fuente"
            name="attribute"
            hint="Por ejemplo groups, memberOf o department."
            required
          />
          <Select
            label="Operador"
            name="operator"
            options={OPERATORS.map((o) => ({ value: o, label: o }))}
          />
          <Field label="Patrón" name="pattern" required />
          <Select
            label="Efecto"
            name="action"
            value={action}
            onChange={(e) => {
              setAction(e.target.value === "add_claim" ? "add_claim" : "assign_role");
            }}
            options={[
              { value: "assign_role", label: "asignar un rol" },
              { value: "add_claim", label: "agregar un claim" },
            ]}
          />
          <Field
            label={action === "assign_role" ? "Id del rol" : "Nombre del claim"}
            name="target"
            required
          />
          {action === "add_claim" && <Field label="Valor del claim" name="claimValue" required />}
          <button className="gd-button" type="submit" disabled={run.busy}>
            Crear regla
          </button>
        </form>
      )}
    </Section>
  );
}
