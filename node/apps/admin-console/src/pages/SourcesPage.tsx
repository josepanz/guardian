// Fuentes de identidad del tenant (internal, oidc_federation, ldap, remote_verifier, trusted_issuer).
// Para el login federado se elige la política MFA: `require_local_mfa` (default seguro, se exige el
// factor local según la política del tenant) o `trust_idp_amr` (se confía en el `amr` del IdP solo si
// trae mfa, hwk u otp). Crear y editar fuentes exige step-up. Los secretos nunca se devuelven.
// Plantillas "Google" y "Apple" (oleada 19c): el servidor completa issuer, endpoints y scopes; acá solo
// se piden los campos propios (client id, Team ID, Key ID, clave .p8 como campo de solo escritura).
import { useEffect, useState, type SyntheticEvent } from "react";
import { items, page } from "../api/parse";
import {
  identitySource,
  sourcePreset,
  type IdentitySource,
  type SourcePreset,
} from "../api/models";
import { query, tenantPath } from "../api/http";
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
  stateLabel,
} from "../components/ui";
import { useI18n } from "../i18n/I18nProvider";
import type { MessageKey, Translate } from "../i18n";
import { useAction } from "../hooks/useAction";
import { MapRulesPanel } from "./MapRulesPanel";
import { useList } from "../hooks/useList";
import { useSession } from "../state/session";

const KINDS = ["internal", "oidc_federation", "ldap", "remote_verifier", "trusted_issuer"] as const;
const policies = (t: Translate): readonly { value: string; label: string }[] => [
  { value: "require_local_mfa", label: t("sources.policy.require") },
  { value: "trust_idp_amr", label: t("sources.policy.trust") },
];

const FIELD_LABELS: Readonly<Record<string, MessageKey>> = {
  "google.clientId": "sources.f.google.clientId",
  "google.secret": "sources.f.google.secret",
  "google.allowedHostedDomains": "sources.f.google.allowedHostedDomains",
  "google.nativeClientIds": "sources.f.nativeClientIds",
  "google.linkByVerifiedEmail": "sources.f.linkByVerifiedEmail",
  "apple.teamId": "sources.f.apple.teamId",
  "apple.keyId": "sources.f.apple.keyId",
  "apple.clientId": "sources.f.apple.clientId",
  "apple.secret": "sources.f.apple.secret",
  "apple.audiences": "sources.f.apple.audiences",
  "apple.nativeClientIds": "sources.f.nativeClientIds",
  "apple.linkByVerifiedEmail": "sources.f.linkByVerifiedEmail",
};

const splitList = (raw: string): string[] =>
  raw
    .split(",")
    .map((x) => x.trim())
    .filter((x) => x !== "");

/** Campos de una plantilla de proveedor; el secreto es de solo escritura (nunca se vuelve a mostrar). */
function PresetFields(props: { readonly preset: SourcePreset; readonly t: Translate }) {
  const { preset, t } = props;
  return (
    <>
      <p className="gd-hint">
        {t("sources.preset.hosts", { hosts: preset.outboundHosts.join(", ") })}
      </p>
      {preset.fields.map((f) => {
        const label = t(FIELD_LABELS[`${preset.id}.${f.key}`] ?? "sources.config");
        if (f.kind === "boolean") {
          return (
            <Check
              key={f.key}
              label={label}
              name={`pf.${f.key}`}
              help={t("sources.f.linkByVerifiedEmail.help")}
            />
          );
        }
        if (f.kind === "secret" && preset.id === "apple") {
          return (
            <div className="gd-field" key={f.key}>
              <label htmlFor="source-secret">{label}</label>
              <textarea
                className="gd-input"
                id="source-secret"
                name="pf.secret"
                rows={4}
                spellCheck={false}
                autoComplete="off"
                maxLength={512}
              />
            </div>
          );
        }
        return (
          <Field
            key={f.key}
            label={label}
            name={`pf.${f.key}`}
            type={f.kind === "secret" ? "password" : "text"}
            autoComplete="off"
            required={f.required}
            {...(f.kind === "list" ? { hint: t("sources.f.listHint") } : {})}
          />
        );
      })}
    </>
  );
}

export function SourcesPage() {
  const { api, can, tenantId } = useSession();
  const { t } = useI18n();
  const [withDeleted, setWithDeleted] = useState(false);
  const list = useList(
    (c) =>
      api.get(
        tenantPath(
          tenantId,
          `/identity-sources${query({ cursor: c, includeDeleted: withDeleted })}`,
        ),
        page(identitySource),
      ),
    `sources:${tenantId}:${String(withDeleted)}`,
  );
  const [presets, setPresets] = useState<readonly SourcePreset[]>([]);
  const [presetId, setPresetId] = useState("");
  useEffect(() => {
    let cancelled = false;
    api
      .get(tenantPath(tenantId, "/identity-sources/presets"), items(sourcePreset))
      .then((found) => {
        if (!cancelled) setPresets(found);
      })
      .catch(() => {
        if (!cancelled) setPresets([]); // sin plantillas la pantalla sigue con la config JSON
      });
    return () => {
      cancelled = true;
    };
  }, [api, tenantId]);
  const activePreset = presets.find((p) => p.id === presetId);
  const [editing, setEditing] = useState<IdentitySource | undefined>(undefined);
  const [mapping, setMapping] = useState<IdentitySource | undefined>(undefined);
  const create = useAction();
  const edit = useAction();

  async function submitCreate(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const chosenKind = data.get("kind");
    const name = data.get("name");
    const policy = data.get("policy");
    const config = data.get("config");
    const kind = activePreset === undefined ? chosenKind : "oidc_federation";
    if (typeof kind !== "string" || typeof name !== "string") return;
    let parsed: unknown;
    let secret: string | undefined;
    if (activePreset !== undefined) {
      const fields: Record<string, unknown> = {};
      for (const f of activePreset.fields) {
        const raw = data.get(`pf.${f.key}`);
        if (f.kind === "secret") {
          secret = typeof raw === "string" && raw.trim() !== "" ? raw : undefined;
        } else if (f.kind === "boolean") {
          if (raw === "on") fields[f.key] = true;
        } else if (typeof raw === "string" && raw.trim() !== "") {
          fields[f.key] = f.kind === "list" ? splitList(raw) : raw.trim();
        }
      }
      parsed = fields;
    }
    try {
      if (activePreset === undefined) {
        parsed =
          typeof config === "string" && config.trim() !== "" ? JSON.parse(config) : undefined;
      }
    } catch {
      create.reset();
      await create.run(() => Promise.reject(new SyntaxError("config")));
      return;
    }
    const ok = await create.run(async () => {
      await api.post(tenantPath(tenantId, "/identity-sources"), {
        kind,
        ...(activePreset === undefined ? {} : { preset: activePreset.id }),
        name: name.trim(),
        ...(parsed === undefined ? {} : { config: parsed }),
        ...(secret === undefined ? {} : { secret }),
        ...(kind === "oidc_federation" && typeof policy === "string"
          ? { federatedMfaPolicy: policy }
          : {}),
      });
    }, t("sources.created"));
    if (ok) {
      form.reset();
      setPresetId("");
      list.reload();
    }
  }

  async function submitEdit(
    event: SyntheticEvent<HTMLFormElement>,
    current: IdentitySource,
  ): Promise<void> {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const policy = data.get("policy");
    const ok = await edit.run(async () => {
      await api.patch(tenantPath(tenantId, `/identity-sources/${encodeURIComponent(current.id)}`), {
        enabled: data.get("enabled") === "on",
        ...(current.kind === "oidc_federation" && typeof policy === "string"
          ? { federatedMfaPolicy: policy }
          : {}),
      });
    }, t("sources.updated"));
    if (ok) {
      setEditing(undefined);
      list.reload();
    }
  }

  return (
    <>
      <ActionStatus action={edit} />
      <Section title={t("sources.title")}>
        <IncludeDeletedToggle checked={withDeleted} onChange={setWithDeleted} />
        <DataTable
          caption={t("sources.caption", { tenant: tenantId })}
          list={list}
          rowKey={(s) => s.id}
          columns={[
            { header: t("integ.name"), cell: (s) => s.name },
            { header: t("integ.type"), cell: (s) => s.kind },
            {
              header: t("sources.enabled"),
              cell: (s) => (s.enabled ? t("sources.yes") : t("sources.no")),
            },
            { header: t("integ.status"), cell: (s) => stateLabel(t, s.status, s.deletedAt) },
            { header: t("integ.priority"), cell: (s) => s.priority },
            {
              header: t("sources.federatedMfa"),
              cell: (s) => (s.kind === "oidc_federation" ? s.federatedMfaPolicy : t("common.none")),
            },
            {
              header: t("integ.actions"),
              cell: (s) => (
                <span className="gd-row-actions">
                  <LifecycleActions
                    name={s.name}
                    status={s.status}
                    deletedAt={s.deletedAt}
                    inactive="disabled"
                    canUpdate={can("identity-sources:update")}
                    busy={edit.busy}
                    onStatus={(status) => {
                      void edit
                        .run(
                          async () => {
                            await api.patch(
                              tenantPath(tenantId, `/identity-sources/${encodeURIComponent(s.id)}`),
                              { status },
                            );
                          },
                          status === "active" ? t("sources.activated") : t("sources.deactivated"),
                        )
                        .then(list.reload);
                    }}
                  />
                  {s.deletedAt === null && can("identity-sources:update") && (
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      onClick={() => {
                        setEditing(s);
                        edit.reset();
                      }}
                    >
                      {t("sources.editLabel", { name: s.name })}
                    </button>
                  )}
                  {s.deletedAt === null &&
                    s.kind !== "internal" &&
                    can("identity-sources:read") && (
                      <button
                        type="button"
                        className="gd-button gd-button--secondary"
                        onClick={() => {
                          setMapping(s);
                        }}
                      >
                        {t("sources.mapLabel", { name: s.name })}
                      </button>
                    )}
                  {s.deletedAt === null && can("identity-sources:delete") && (
                    <ConfirmButton
                      label={t("sources.deleteLabel", { name: s.name })}
                      onConfirm={() => {
                        void edit
                          .run(async () => {
                            await api.delete(
                              tenantPath(tenantId, `/identity-sources/${encodeURIComponent(s.id)}`),
                            );
                          }, t("sources.deleted"))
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
      {mapping !== undefined && <MapRulesPanel key={mapping.id} source={mapping} />}
      {editing !== undefined && (
        <Section title={t("sources.editLabel", { name: editing.name })}>
          <form
            key={editing.id}
            onSubmit={(e) => {
              void submitEdit(e, editing);
            }}
            noValidate
          >
            <Check label={t("sources.enabled")} name="enabled" defaultChecked={editing.enabled} />
            {editing.kind === "oidc_federation" && (
              <Select
                label={t("sources.federatedPolicy")}
                name="policy"
                options={policies(t)}
                defaultValue={editing.federatedMfaPolicy}
              />
            )}
            <button className="gd-button" type="submit" disabled={edit.busy}>
              {t("sources.save")}
            </button>
          </form>
        </Section>
      )}
      {can("identity-sources:create") && (
        <Section title={t("sources.new")}>
          <form
            onSubmit={(e) => {
              void submitCreate(e);
            }}
            noValidate
          >
            {presets.length > 0 && (
              <Select
                label={t("sources.preset")}
                name="preset"
                value={presetId}
                onChange={(e) => {
                  setPresetId(e.target.value);
                }}
                options={[
                  { value: "", label: t("sources.preset.none") },
                  ...presets.map((p) => ({ value: p.id, label: p.name })),
                ]}
              />
            )}
            {activePreset === undefined && (
              <Select
                label={t("sources.kind")}
                name="kind"
                options={KINDS.map((k) => ({ value: k, label: k }))}
              />
            )}
            <Field label={t("sources.name")} name="name" maxLength={64} required />
            <Select
              label={t("sources.policyOidc")}
              name="policy"
              options={policies(t)}
              defaultValue="require_local_mfa"
            />
            {activePreset === undefined ? (
              <div className="gd-field">
                <label htmlFor="source-config">{t("sources.config")}</label>
                <textarea className="gd-input" id="source-config" name="config" rows={5} />
              </div>
            ) : (
              <PresetFields preset={activePreset} t={t} />
            )}
            <ActionStatus action={create} />
            <button className="gd-button" type="submit" disabled={create.busy}>
              {t("sources.createButton")}
            </button>
          </form>
        </Section>
      )}
    </>
  );
}
