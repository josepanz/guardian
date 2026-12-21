// Política MFA de UN rol (oleada 18a, en pantalla desde la 20e). El modelo real vive en el tenant
// (`settings.mfa.roles[<rol>] = { mode, allowedFactors }`): no hay "factor obligatorio" suelto, el rol
// declara un modo (off / optional / required) y los factores que acepta. Se guarda con el PATCH del
// tenant (permiso `tenants:update`, step-up y auditoría `MFA_POLICY_CHANGED` los impone el servidor).
// Parte del documento vigente y solo cambia la entrada de este rol; vacío = el rol sin política propia.
import { useEffect, useState, type SyntheticEvent } from "react";
import { checked, text } from "../api/forms";
import { tenant, type Tenant } from "../api/models";
import { record } from "../api/parse";
import { ActionStatus, Select } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";
import { MFA_FACTORS, MfaFactorChecks } from "./mfa-fields";

const MODES = ["off", "optional", "required"] as const;

/** Documento `mfa` resultante de fijar (o quitar) la política del rol; el resto queda intacto. */
export function withRoleMfa(
  current: Tenant["mfa"],
  roleName: string,
  mode: string,
  factors: readonly string[],
): Record<string, unknown> {
  const base: Record<string, unknown> = { ...(current ?? {}) };
  if (roleName === "__proto__") return base;
  const roles: Record<string, unknown> = { ...(record(base.roles) ?? {}) };
  const allowed = factors.filter((f) => MFA_FACTORS.includes(f));
  if (mode === "" && allowed.length === 0) {
    // eslint-disable-next-line @typescript-eslint/no-dynamic-delete -- clave de un mapa por rol
    delete roles[roleName];
  } else {
    roles[roleName] = {
      ...(mode === "" ? {} : { mode }),
      ...(allowed.length === 0 ? {} : { allowedFactors: allowed }),
    };
  }
  return { ...base, roles };
}

export function RoleMfaForm(props: { readonly roleName: string }) {
  const { api, tenantId } = useSession();
  const { t } = useI18n();
  const action = useAction();
  const [current, setCurrent] = useState<Tenant | undefined>(undefined);
  const [nonce, setNonce] = useState(0);
  useEffect(() => {
    let cancelled = false;
    api
      .get(`/v1/admin/tenants/${encodeURIComponent(tenantId)}`, tenant)
      .then((tn) => {
        if (!cancelled) setCurrent(tn);
      })
      .catch(() => {
        if (!cancelled) setCurrent(undefined);
      });
    return () => {
      cancelled = true;
    };
  }, [api, tenantId, nonce]);
  if (current === undefined) return null;
  const own = record(record(current.mfa?.roles)?.[props.roleName]);
  const ownMode = typeof own?.mode === "string" ? own.mode : "";
  const ownFactors = Array.isArray(own?.allowedFactors)
    ? own.allowedFactors.filter((f): f is string => typeof f === "string")
    : [];

  async function submit(event: SyntheticEvent<HTMLFormElement>, tn: Tenant): Promise<void> {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const ok = await action.run(async () => {
      await api.patch(`/v1/admin/tenants/${encodeURIComponent(tn.id)}`, {
        mfa: withRoleMfa(
          tn.mfa,
          props.roleName,
          text(data, "roleMfaMode"),
          checked(data, "mfaFactors"),
        ),
      });
    }, t("roles.mfa.saved"));
    if (ok) setNonce((n) => n + 1);
  }

  return (
    <form
      key={`${props.roleName}:${String(nonce)}`}
      onSubmit={(e) => {
        void submit(e, current);
      }}
      noValidate
    >
      <h3>{t("roles.mfa.title", { name: props.roleName })}</h3>
      <p className="gd-hint">{t("roles.mfa.hint")}</p>
      <Select
        label={t("roles.mfa.mode")}
        name="roleMfaMode"
        defaultValue={ownMode}
        options={[
          { value: "", label: t("roles.mfa.none") },
          ...MODES.map((m) => ({ value: m, label: t(`tenants.mode.${m}`) })),
        ]}
      />
      <MfaFactorChecks legend={t("roles.mfa.factors")} selected={ownFactors} />
      <ActionStatus action={action} />
      <button className="gd-button" type="submit" disabled={action.busy}>
        {t("roles.mfa.save")}
      </button>
    </form>
  );
}
