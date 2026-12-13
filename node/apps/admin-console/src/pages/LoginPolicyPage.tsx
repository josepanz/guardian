// Política de login: intentos fallidos y bloqueos progresivos, por tenant y de plataforma (por IP).
// Lo efectivo sale de la base y, si falta un campo, del entorno; un campo vacío vuelve al valor de
// entorno. Cambiarla puede debilitar la protección contra fuerza bruta: el servidor exige step-up
// (el aviso global ofrece reautenticar) y valida rangos y `máximo >= base` (422 con razones).
import { useCallback, useEffect, useState, type SyntheticEvent } from "react";
import { policyView, type PolicyView } from "../api/models";
import { tenantPath } from "../api/http";
import { ActionStatus, Alert, Field, Section } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useSession } from "../state/session";

interface FieldDef {
  readonly key: string;
  readonly label: string;
}

const TENANT_FIELDS: readonly FieldDef[] = [
  { key: "maxFailedAttempts", label: "Intentos fallidos antes de bloquear" },
  { key: "lockoutSeconds", label: "Bloqueo inicial (segundos)" },
  { key: "lockoutMaxSeconds", label: "Bloqueo máximo (segundos)" },
];

const IP_FIELDS: readonly FieldDef[] = [
  { key: "ipMaxFailedAttempts", label: "Intentos fallidos por IP antes de bloquear" },
  { key: "ipLockoutSeconds", label: "Bloqueo inicial por IP (segundos)" },
  { key: "ipLockoutMaxSeconds", label: "Bloqueo máximo por IP (segundos)" },
];

function PolicyForm(props: {
  readonly title: string;
  readonly path: string;
  readonly fields: readonly FieldDef[];
  readonly canWrite: boolean;
}) {
  const { api, describe } = useSession();
  const { path, fields } = props;
  const [view, setView] = useState<PolicyView | undefined>(undefined);
  const [error, setError] = useState<string | undefined>(undefined);
  const save = useAction();

  const load = useCallback(() => {
    api
      .get(path, policyView)
      .then((v) => {
        setView(v);
        setError(undefined);
      })
      .catch((e: unknown) => {
        setError(describe(e));
      });
  }, [api, path, describe]);
  useEffect(load, [load]);

  async function submit(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const body: Record<string, number> = {};
    for (const f of fields) {
      const raw = data.get(f.key);
      if (typeof raw === "string" && raw.trim() !== "") body[f.key] = Number(raw);
    }
    await save.run(async () => {
      const res = await api.put(path, body);
      const next = policyView(res.body);
      if (next !== undefined) setView(next);
    }, "Política guardada.");
  }

  return (
    <Section title={props.title}>
      <Alert message={error} />
      {view !== undefined && (
        <form
          key={JSON.stringify(view.configured)}
          onSubmit={(e) => {
            void submit(e);
          }}
          noValidate
        >
          {fields.map((f) => (
            <Field
              key={f.key}
              label={f.label}
              name={f.key}
              type="number"
              min={1}
              step={1}
              defaultValue={view.configured[f.key] ?? ""}
              placeholder={String(view.defaults[f.key] ?? "")}
              hint={`Efectivo: ${String(view.effective[f.key] ?? "—")} · Entorno: ${String(view.defaults[f.key] ?? "—")}. Vacío usa el valor de entorno.`}
              disabled={!props.canWrite}
            />
          ))}
          <ActionStatus action={save} />
          {props.canWrite && (
            <>
              <p className="gd-hint">
                Guardar exige una autenticación con segundo factor reciente.
              </p>
              <button className="gd-button" type="submit" disabled={save.busy}>
                Guardar {props.title.toLowerCase()}
              </button>
            </>
          )}
        </form>
      )}
    </Section>
  );
}

export function LoginPolicyPage() {
  const { can, tenantId } = useSession();
  return (
    <>
      <PolicyForm
        title="Política del tenant"
        path={tenantPath(tenantId, "/login-policy")}
        fields={TENANT_FIELDS}
        canWrite={can("login-policy:update")}
      />
      {can("platform-settings:read") && (
        <PolicyForm
          title="Política de plataforma (por IP)"
          path="/v1/admin/platform/login-policy"
          fields={IP_FIELDS}
          canWrite={can("platform-settings:update")}
        />
      )}
    </>
  );
}
