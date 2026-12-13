// Política de login: intentos fallidos y bloqueos progresivos, por tenant y de plataforma (por IP).
// Lo efectivo sale de la base y, si falta un campo, del entorno; un campo vacío vuelve al valor de
// entorno. Cambiarla puede debilitar la protección contra fuerza bruta: el servidor exige step-up
// (el aviso global ofrece reautenticar) y valida rangos y `máximo >= base` (422 con razones).
import { useCallback, useEffect, useState, type SyntheticEvent } from "react";
import { policyView, type PolicyView } from "../api/models";
import { tenantPath } from "../api/http";
import { ActionStatus, Alert, Field, Section } from "../components/ui";
import { useAction } from "../hooks/useAction";
import type { MessageKey } from "../i18n";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";

interface FieldDef {
  readonly key: string;
  readonly labelKey: MessageKey;
}

const TENANT_FIELDS: readonly FieldDef[] = [
  { key: "maxFailedAttempts", labelKey: "loginPolicy.maxFailedAttempts" },
  { key: "lockoutSeconds", labelKey: "loginPolicy.lockoutSeconds" },
  { key: "lockoutMaxSeconds", labelKey: "loginPolicy.lockoutMaxSeconds" },
];

const IP_FIELDS: readonly FieldDef[] = [
  { key: "ipMaxFailedAttempts", labelKey: "loginPolicy.ipMaxFailedAttempts" },
  { key: "ipLockoutSeconds", labelKey: "loginPolicy.ipLockoutSeconds" },
  { key: "ipLockoutMaxSeconds", labelKey: "loginPolicy.ipLockoutMaxSeconds" },
];

function PolicyForm(props: {
  readonly title: string;
  readonly saveLabel: string;
  readonly path: string;
  readonly fields: readonly FieldDef[];
  readonly canWrite: boolean;
}) {
  const { api, describe } = useSession();
  const { t } = useI18n();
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
    }, t("loginPolicy.saved"));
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
              label={t(f.labelKey)}
              name={f.key}
              type="number"
              min={1}
              step={1}
              defaultValue={view.configured[f.key] ?? ""}
              placeholder={String(view.defaults[f.key] ?? "")}
              hint={t("loginPolicy.hint", {
                effective: String(view.effective[f.key] ?? "—"),
                env: String(view.defaults[f.key] ?? "—"),
              })}
              disabled={!props.canWrite}
            />
          ))}
          <ActionStatus action={save} />
          {props.canWrite && (
            <>
              <p className="gd-hint">{t("loginPolicy.stepUp")}</p>
              <button className="gd-button" type="submit" disabled={save.busy}>
                {props.saveLabel}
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
  const { t } = useI18n();
  return (
    <>
      <PolicyForm
        title={t("loginPolicy.tenantTitle")}
        saveLabel={t("loginPolicy.saveTenant")}
        path={tenantPath(tenantId, "/login-policy")}
        fields={TENANT_FIELDS}
        canWrite={can("login-policy:update")}
      />
      {can("platform-settings:read") && (
        <PolicyForm
          title={t("loginPolicy.platformTitle")}
          saveLabel={t("loginPolicy.savePlatform")}
          path="/v1/admin/platform/login-policy"
          fields={IP_FIELDS}
          canWrite={can("platform-settings:update")}
        />
      )}
    </>
  );
}
