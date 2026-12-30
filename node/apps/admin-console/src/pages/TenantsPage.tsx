// Tenants: alta (maker-checker si está activo), edición de nombre y estado, passkey como primer
// factor y modo MFA, y selección del tenant sobre el que opera el resto de la consola. Cambiar la
// política MFA o crear tenants exige step-up: el aviso global ofrece reautenticar.
import { useState, type SyntheticEvent } from "react";
import { AttributesEditor } from "../components/AttributeFields";
import { checked, text } from "../api/forms";
import { page, record } from "../api/parse";
import { query } from "../api/http";
import { tenant, type Tenant } from "../api/models";
import {
  ActionStatus,
  Check,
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
import { MfaFactorChecks, MFA_FACTORS } from "./mfa-fields";

const PROFILES = [
  { value: "classic", label: "classic (ES256)" },
  { value: "hybrid", label: "hybrid (ES256 + ML-DSA-65)" },
  { value: "pq", label: "pq (ML-DSA-65)" },
];

const MODE_KEYS = [
  { value: "", key: "tenants.mode.keep" },
  { value: "off", key: "tenants.mode.off" },
  { value: "optional", key: "tenants.mode.optional" },
  { value: "required", key: "tenants.mode.required" },
] as const;

/**
 * `mfa` del PATCH: parte del documento vigente y solo cambia lo que se tocó (modo, factores, y el modo
 * de un rol). Nada tocado = no se manda `mfa`.
 */
function mfaPatch(current: Tenant, data: FormData): { mfa?: Record<string, unknown> } {
  const mode = text(data, "mode");
  const factors = checked(data, "mfaFactors").filter((f) => MFA_FACTORS.includes(f));
  const role = text(data, "roleName");
  const roleMode = text(data, "roleMode");
  const changesRole = role !== "" && role !== "__proto__" && roleMode !== "";
  if (mode === "" && factors.length === 0 && !changesRole) return {};
  const base = { ...(current.mfa ?? {}) };
  const roles = { ...(record(base.roles) ?? {}) };
  if (changesRole) roles[role] = { ...(record(roles[role]) ?? {}), mode: roleMode };
  return {
    mfa: {
      ...base,
      ...(mode === "" ? {} : { mode }),
      ...(factors.length === 0 ? {} : { allowedFactors: factors }),
      ...(changesRole ? { roles } : {}),
    },
  };
}

export function TenantsPage() {
  const { api, can, tenantId, setOperatingTenant } = useSession();
  const { t } = useI18n();
  const [withDeleted, setWithDeleted] = useState(false);
  const list = useList(
    (cursor) =>
      api.get(`/v1/admin/tenants${query({ cursor, includeDeleted: withDeleted })}`, page(tenant)),
    `tenants:${String(withDeleted)}`,
  );
  const [editing, setEditing] = useState<Tenant | undefined>(undefined);
  const create = useAction();
  const edit = useAction();

  async function submitCreate(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const slug = data.get("slug");
    const name = data.get("name");
    if (typeof slug !== "string" || typeof name !== "string") return;
    const ok = await create.run(async () => {
      const res = await api.post("/v1/admin/tenants", { slug: slug.trim(), name: name.trim() });
      return res.status === 202 ? t("tenants.pending") : undefined;
    }, t("tenants.created"));
    if (ok) {
      form.reset();
      list.reload();
    }
  }

  async function submitEdit(
    event: SyntheticEvent<HTMLFormElement>,
    current: Tenant,
  ): Promise<void> {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const name = data.get("name");
    const status = data.get("status");
    const profile = data.get("tokenProfile");
    const body: Record<string, unknown> = {
      ...(typeof name === "string" && name.trim() !== current.name ? { name: name.trim() } : {}),
      ...(typeof status === "string" && status !== current.status ? { status } : {}),
      passkeyLogin: data.get("passkeyLogin") === "on",
      ...((data.get("registrationEnabled") === "on") !== current.registrationEnabled
        ? { registrationEnabled: data.get("registrationEnabled") === "on" }
        : {}),
      ...(typeof profile === "string" && profile !== current.tokenProfile
        ? { tokenProfile: profile }
        : {}),
      ...mfaPatch(current, data),
    };
    const ok = await edit.run(async () => {
      await api.patch(`/v1/admin/tenants/${encodeURIComponent(current.id)}`, body);
    }, t("tenants.updated"));
    if (ok) {
      setEditing(undefined);
      list.reload();
    }
  }

  return (
    <>
      <ActionStatus action={edit} />
      <Section title={t("route.tenants")}>
        <IncludeDeletedToggle checked={withDeleted} onChange={setWithDeleted} />
        <DataTable
          caption={t("tenants.caption")}
          list={list}
          rowKey={(row) => row.id}
          columns={[
            { header: t("tenants.col.slug"), cell: (row) => row.slug },
            { header: t("tenants.col.name"), cell: (row) => row.name },
            {
              header: t("tenants.col.status"),
              cell: (row) => <StateBadge status={row.status} deletedAt={row.deletedAt} />,
            },
            {
              header: t("tenants.col.passkey"),
              cell: (row) =>
                row.passkeyLogin ? t("tenants.passkey.on") : t("tenants.passkey.off"),
            },
            { header: t("tenants.col.profile"), cell: (row) => row.tokenProfile },
            {
              header: t("identity.actions"),
              cell: (row) => (
                <span className="gd-row-actions">
                  <LifecycleActions
                    name={row.slug}
                    status={row.status}
                    deletedAt={row.deletedAt}
                    inactive="suspended"
                    canUpdate={can("tenants:update")}
                    busy={edit.busy}
                    onStatus={(status) => {
                      void edit
                        .run(
                          async () => {
                            await api.patch(`/v1/admin/tenants/${encodeURIComponent(row.id)}`, {
                              status,
                            });
                          },
                          status === "active" ? t("tenants.activated") : t("tenants.deactivated"),
                        )
                        .then(list.reload);
                    }}
                    onRestore={() => {
                      void edit
                        .run(async () => {
                          await api.post(`/v1/admin/tenants/${encodeURIComponent(row.id)}/restore`);
                        }, t("tenants.restored"))
                        .then(list.reload);
                    }}
                  />
                  {row.deletedAt === null && (
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      disabled={row.id === tenantId}
                      onClick={() => {
                        setOperatingTenant({ id: row.id, slug: row.slug, name: row.name });
                      }}
                    >
                      {row.id === tenantId
                        ? t("tenants.operatingHere")
                        : t("tenants.operateOn", { slug: row.slug })}
                    </button>
                  )}
                  {row.deletedAt === null && can("tenants:update") && (
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      onClick={() => {
                        setEditing(row);
                        edit.reset();
                      }}
                    >
                      {t("tenants.editRow", { slug: row.slug })}
                    </button>
                  )}
                  {row.deletedAt === null && can("tenants:delete") && (
                    <ConfirmButton
                      label={t("tenants.deleteRow", { slug: row.slug })}
                      onConfirm={() => {
                        void edit
                          .run(async () => {
                            await api.delete(`/v1/admin/tenants/${encodeURIComponent(row.id)}`);
                          }, t("tenants.deleted"))
                          .then(list.reload);
                      }}
                    />
                  )}
                </span>
              ),
            },
          ]}
        />
      </Section>
      {editing !== undefined && (
        <Section title={t("tenants.editRow", { slug: editing.slug })}>
          <form
            key={editing.id}
            onSubmit={(e) => {
              void submitEdit(e, editing);
            }}
            noValidate
          >
            <Field
              label={t("tenants.col.name")}
              name="name"
              defaultValue={editing.name}
              maxLength={120}
            />
            <Select
              label={t("tenants.col.status")}
              name="status"
              defaultValue={editing.status}
              options={[
                { value: "active", label: t("tenants.status.active") },
                { value: "suspended", label: t("tenants.status.suspended") },
              ]}
            />
            <Check
              label={t("tenants.passkeyLogin")}
              name="passkeyLogin"
              defaultChecked={editing.passkeyLogin}
            />
            <Check
              label={t("tenants.registrationEnabled")}
              name="registrationEnabled"
              defaultChecked={editing.registrationEnabled}
            />
            <p className="gd-hint">{t("tenants.registrationHint")}</p>
            <Select
              label={t("tenants.mfaMode")}
              name="mode"
              help={t("help.mfa.policy")}
              options={MODE_KEYS.map((m) => ({ value: m.value, label: t(m.key) }))}
              defaultValue=""
            />
            <MfaFactorChecks legend={t("tenants.mfa.factors")} />
            <Field label={t("tenants.mfa.role")} name="roleName" maxLength={64} />
            <Select
              label={t("tenants.mfa.roleMode")}
              name="roleMode"
              options={MODE_KEYS.map((m) => ({ value: m.value, label: t(m.key) }))}
              defaultValue=""
            />
            <Select
              label={t("tenants.tokenProfile")}
              name="tokenProfile"
              options={PROFILES}
              defaultValue={editing.tokenProfile}
            />
            <p className="gd-hint">{t("tenants.profileHint")}</p>
            <p className="gd-hint">{t("tenants.policyHint")}</p>
            <button className="gd-button" type="submit" disabled={edit.busy}>
              {t("tenants.saveChanges")}
            </button>
          </form>
        </Section>
      )}
      {editing !== undefined && (
        <AttributesEditor
          key={`attrs-${editing.id}`}
          entity="tenant"
          owner={editing.id}
          path=""
          name={editing.name}
          current={editing.attributes}
          canWrite={can("tenants:update")}
          onSaved={list.reload}
        />
      )}
      {can("tenants:create") && (
        <Section title={t("tenants.new")}>
          <form
            onSubmit={(e) => {
              void submitCreate(e);
            }}
            noValidate
          >
            <Field
              label={t("tenants.col.slug")}
              name="slug"
              pattern="[a-z0-9][a-z0-9-]*"
              maxLength={64}
              required
            />
            <Field label={t("tenants.nameLabel")} name="name" maxLength={120} required />
            <ActionStatus action={create} />
            <button className="gd-button" type="submit" disabled={create.busy}>
              {t("tenants.createButton")}
            </button>
          </form>
        </Section>
      )}
    </>
  );
}
