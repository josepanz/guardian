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
  SecretOnce,
  Select,
  StateBadge,
} from "../components/ui";
import { useI18n } from "../i18n/I18nProvider";
import type { MessageKey, Translate } from "../i18n";
import { useAction } from "../hooks/useAction";
import { MapRulesPanel } from "./MapRulesPanel";
import { SourceGenericFields } from "./SourceGenericFields";
import { genericEditedConfig, genericSchemaOf } from "./source-generic-model";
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

const asText = (v: unknown): string => (typeof v === "string" ? v : "");
const asList = (v: unknown): string =>
  Array.isArray(v) ? v.filter((x): x is string => typeof x === "string").join(", ") : "";

/**
 * Campos de una plantilla de proveedor; el secreto es de solo escritura (nunca se vuelve a mostrar). Al
 * editar (`current` = config vigente) se precargan los valores no secretos y el secreto, vacío, conserva
 * el guardado: solo se manda si se escribe uno nuevo (p. ej. la rotación de la clave .p8 de Apple).
 */
function PresetFields(props: {
  readonly preset: SourcePreset;
  readonly t: Translate;
  readonly current?: Readonly<Record<string, unknown>>;
  readonly hasSecret?: boolean;
}) {
  const { preset, t, current } = props;
  const editing = current !== undefined;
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
              defaultChecked={current?.[f.key] === true}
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
              {editing && (
                <p className="gd-hint">
                  {props.hasSecret === true
                    ? t("sources.f.secretKeep")
                    : t("sources.f.secretMissing")}
                </p>
              )}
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
            required={f.required && !(editing && f.kind === "secret")}
            {...(editing && f.kind !== "secret"
              ? {
                  defaultValue: f.kind === "list" ? asList(current[f.key]) : asText(current[f.key]),
                }
              : {})}
            {...(f.kind === "list" ? { hint: t("sources.f.listHint") } : {})}
            {...(editing && f.kind === "secret" ? { hint: t("sources.f.secretKeep") } : {})}
          />
        );
      })}
    </>
  );
}

/** `google` | `apple` si la fuente salió de una plantilla (`config.provider`). */
const providerOf = (s: IdentitySource): "google" | "apple" | undefined => {
  const p = s.config.provider;
  return p === "google" || p === "apple" ? p : undefined;
};

/**
 * Config resultante de editar una fuente de plantilla: parte de la vigente y pisa solo los campos del
 * formulario (lista o texto vacío = se quita la clave; el secreto se trata aparte). Pura: se prueba sin UI.
 */
export function editedConfig(
  preset: SourcePreset,
  current: Readonly<Record<string, unknown>>,
  data: FormData,
): { readonly config: Record<string, unknown>; readonly secret: string | undefined } {
  const config: Record<string, unknown> = { ...current };
  let secret: string | undefined;
  for (const f of preset.fields) {
    const raw = data.get(`pf.${f.key}`);
    const value = typeof raw === "string" ? raw : "";
    if (f.kind === "secret") {
      secret = value.trim() !== "" ? value : undefined;
    } else if (f.kind === "boolean") {
      config[f.key] = raw === "on";
    } else if (value.trim() === "") {
      // eslint-disable-next-line @typescript-eslint/no-dynamic-delete -- clave de un mapa de config
      delete config[f.key];
    } else {
      config[f.key] = f.kind === "list" ? splitList(value) : value.trim();
    }
  }
  return { config, secret };
}

export function SourcesPage() {
  const { api, can, tenantId, operatingTenant } = useSession();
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
  const editingPreset =
    editing === undefined ? undefined : presets.find((p) => p.id === providerOf(editing));
  const editingGeneric =
    editing === undefined || editingPreset !== undefined
      ? undefined
      : genericSchemaOf(editing.kind);
  const create = useAction();
  const edit = useAction();
  const [rotated, setRotated] = useState<string | undefined>(undefined);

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
    const provider = providerOf(current);
    const preset = presets.find((p) => p.id === provider);
    const generic = preset === undefined ? genericSchemaOf(current.kind) : undefined;
    const edited =
      preset !== undefined
        ? { ...editedConfig(preset, current.config, data), rotateSecret: false }
        : generic === undefined
          ? undefined
          : genericEditedConfig(generic, current.config, data);
    const ok = await edit.run(async () => {
      const res = await api.patch(
        tenantPath(tenantId, `/identity-sources/${encodeURIComponent(current.id)}`),
        {
          enabled: data.get("enabled") === "on",
          ...(current.kind === "oidc_federation" && typeof policy === "string"
            ? { federatedMfaPolicy: policy }
            : {}),
          ...(edited === undefined ? {} : { config: edited.config }),
          ...(edited?.secret === undefined ? {} : { secret: edited.secret }),
          ...(edited?.rotateSecret === true ? { rotateSecret: true } : {}),
        },
      );
      const body = res.body;
      const key =
        typeof body === "object" && body !== null ? (body as { secret?: unknown }).secret : null;
      if (edited?.rotateSecret === true && typeof key === "string") setRotated(key);
    }, t("sources.updated"));
    if (ok) {
      setEditing(undefined);
      list.reload();
    }
  }

  return (
    <>
      <ActionStatus action={edit} />
      {rotated !== undefined && (
        <SecretOnce
          title={t("sources.g.rotated")}
          secrets={[{ label: t("sources.g.edit.title"), value: rotated }]}
          onDismiss={() => {
            setRotated(undefined);
          }}
        />
      )}
      <Section title={t("sources.title")}>
        <IncludeDeletedToggle checked={withDeleted} onChange={setWithDeleted} />
        <DataTable
          caption={t("sources.caption", { tenant: operatingTenant.name })}
          list={list}
          rowKey={(s) => s.id}
          columns={[
            { header: t("integ.name"), cell: (s) => s.name },
            { header: t("integ.type"), cell: (s) => s.kind },
            {
              header: t("sources.enabled"),
              cell: (s) => (s.enabled ? t("sources.yes") : t("sources.no")),
            },
            {
              header: t("integ.status"),
              cell: (s) => <StateBadge status={s.status} deletedAt={s.deletedAt} />,
            },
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
            {editingPreset !== undefined && (
              <PresetFields
                preset={editingPreset}
                t={t}
                current={editing.config}
                hasSecret={editing.hasSecret}
              />
            )}
            {editingPreset === undefined && editingGeneric !== undefined && (
              <SourceGenericFields
                schema={editingGeneric}
                t={t}
                current={editing.config}
                hasSecret={editing.hasSecret}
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
