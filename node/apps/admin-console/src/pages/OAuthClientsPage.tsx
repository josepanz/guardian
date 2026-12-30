// Clientes OAuth del tenant: alta con redirect URIs exactas (sin comodines), grants permitidos y método
// de autenticación; el secreto de un cliente confidencial se muestra UNA vez (alta o rotación) y las
// claves públicas de `private_key_jwt` se agregan y retiran (con gracia opcional). Borrado lógico con
// restore (vuelve suspendido y sin credenciales). Crear, cambiar y rotar exige step-up. Los clientes de un
// API Client no aparecen: se administran en "Clients".
import { ResourceAllowlist, RESOURCE_ALLOW_FIELD } from "./ResourceAllowlist";
import { useState, type SyntheticEvent } from "react";
import { AttributeFields, AttributesEditor } from "../components/AttributeFields";
import { readAttributes } from "../attributes/attribute-form";
import { useAttributeDefs } from "../hooks/useAttributeDefs";
import { checked, lines, text, words } from "../api/forms";
import { oauthClient, type OAuthClient } from "../api/models";
import { page, record, str } from "../api/parse";
import { query, tenantPath } from "../api/http";
import {
  ActionStatus,
  Area,
  Check,
  ConfirmButton,
  DataTable,
  Field,
  IncludeDeletedToggle,
  LifecycleActions,
  Section,
  SecretOnce,
  Select,
  TableScroll,
  StateBadge,
} from "../components/ui";
import { useI18n } from "../i18n/I18nProvider";
import type { Translate } from "../i18n";
import { useAction } from "../hooks/useAction";
import { MfaFactorChecks, MFA_FACTORS, mfaModeOptions } from "./mfa-fields";
import { useList } from "../hooks/useList";
import { ClientAccessForm } from "./ClientAccessForm";
import { ClientPermissionsView } from "./ClientPermissionsView";
import { ClientRedirectFields } from "./ClientRedirectFields";
import type { ApplicationKind } from "./redirect-rules";
import { useSession } from "../state/session";
import { AUTH_METHODS, DEFAULT_GRANT, GRANTS, SECRET_METHODS } from "./oauth-grants";

const tokenProfiles = (t: Translate): readonly { value: string; label: string }[] => [
  { value: "", label: t("oauthClients.profile.inherit") },
  { value: "classic", label: "classic (ES256)" },
  { value: "hybrid", label: "hybrid (ES256 + ML-DSA-65)" },
  { value: "pq", label: "pq (ML-DSA-65)" },
];

/** `mfa` del cuerpo de alta: solo si se eligió un modo (sin elegir = el cliente no aporta política). */
function mfaBody(data: FormData): { mfa?: Record<string, unknown> } {
  const mode = text(data, "mfaMode");
  if (mode === "") return {};
  const factors = checked(data, "mfaFactors").filter((f) => MFA_FACTORS.includes(f));
  return { mfa: { mode, ...(factors.length > 0 ? { allowedFactors: factors } : {}) } };
}

function mfaSummary(t: Translate, mfa: OAuthClient["mfa"]): string {
  if (mfa === null) return t("oauthClients.mfa.none");
  const mode = mfa.mode === "required" ? "oauthClients.mfa.required" : "oauthClients.mfa.optional";
  return mfa.allowedFactors.length === 0
    ? t(mode)
    : `${t(mode)} (${mfa.allowedFactors.join(", ")})`;
}

/** Política MFA del cliente seleccionado: opcional por defecto, obligatoria solo si se marca. */
function ClientMfa(props: {
  readonly client: OAuthClient;
  readonly path: string;
  readonly onChange: (c: OAuthClient) => void;
}) {
  const { api } = useSession();
  const { t } = useI18n();
  const { client } = props;
  const action = useAction();

  async function save(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const body = text(data, "mfaMode") === "" ? { mfa: null } : mfaBody(data);
    await action.run(async () => {
      const res = await api.patch(props.path, body);
      const next = oauthClient(res.body);
      if (next !== undefined) props.onChange(next);
    }, t("oauthClients.mfa.saved"));
  }

  return (
    <Section title={t("oauthClients.mfaOf", { name: client.name })}>
      <ActionStatus action={action} />
      <form
        onSubmit={(e) => {
          void save(e);
        }}
        noValidate
      >
        <Select
          label={t("oauthClients.mfa.label")}
          name="mfaMode"
          help={t("help.mfa.policy")}
          defaultValue={client.mfa?.mode ?? ""}
          options={mfaModeOptions(t)}
        />
        <MfaFactorChecks selected={client.mfa?.allowedFactors ?? []} />
        <button className="gd-button" type="submit" disabled={action.busy}>
          {t("oauthClients.mfa.save")}
        </button>
      </form>
    </Section>
  );
}

/** Cuerpo `attestation` del formulario: `null` (apagada y sin datos) la quita. */
function attestationBody(data: FormData): { attestation: Record<string, unknown> | null } {
  const mode = text(data, "attMode");
  const pkg = text(data, "attPackage");
  const certs = lines(data, "attCerts");
  const team = text(data, "attTeam");
  const bundle = text(data, "attBundle");
  const hasAndroid = pkg !== "" || certs.length > 0;
  const hasIos = team !== "" || bundle !== "";
  if (mode === "off" && !hasAndroid && !hasIos) return { attestation: null };
  return {
    attestation: {
      mode,
      ...(hasAndroid
        ? {
            android: {
              packageName: pkg,
              certSha256: certs,
              requireDeviceIntegrity: text(data, "attIntegrity"),
              requirePlayRecognized: data.get("attRecognized") === "on",
            },
          }
        : {}),
      ...(hasIos
        ? { ios: { teamId: team, bundleId: bundle, environment: text(data, "attEnv") } }
        : {}),
    },
  };
}

/** Atestación de app (Play Integrity / App Attest) del cliente nativo seleccionado. */
function ClientAttestationForm(props: {
  readonly client: OAuthClient;
  readonly path: string;
  readonly onChange: (c: OAuthClient) => void;
}) {
  const { api } = useSession();
  const { t } = useI18n();
  const { client } = props;
  const att = client.attestation;
  const action = useAction();

  async function save(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const body = attestationBody(new FormData(event.currentTarget));
    await action.run(async () => {
      const res = await api.patch(props.path, body);
      const next = oauthClient(res.body);
      if (next !== undefined) props.onChange(next);
    }, t("oauthClients.att.saved"));
  }

  return (
    <Section title={t("oauthClients.att.title", { name: client.name })}>
      <ActionStatus action={action} />
      <form
        onSubmit={(e) => {
          void save(e);
        }}
        noValidate
      >
        <Select
          label={t("oauthClients.att.mode")}
          name="attMode"
          help={t("help.oauth.attestation")}
          defaultValue={att?.mode ?? "off"}
          options={[
            { value: "off", label: t("oauthClients.att.off") },
            { value: "shadow", label: t("oauthClients.att.shadow") },
            { value: "enforce", label: t("oauthClients.att.enforce") },
          ]}
        />
        <fieldset className="gd-fieldset">
          <legend>{t("oauthClients.att.android")}</legend>
          <Field
            label={t("oauthClients.att.packageName")}
            name="attPackage"
            maxLength={255}
            defaultValue={att?.android?.packageName ?? ""}
          />
          <Area
            label={t("oauthClients.att.certs")}
            name="attCerts"
            rows={3}
            defaultValue={att?.android?.certSha256.join("\n") ?? ""}
          />
          <Select
            label={t("oauthClients.att.integrity")}
            name="attIntegrity"
            defaultValue={att?.android?.requireDeviceIntegrity ?? "device"}
            options={[
              { value: "basic", label: t("oauthClients.att.basic") },
              { value: "device", label: t("oauthClients.att.device") },
              { value: "strong", label: t("oauthClients.att.strong") },
            ]}
          />
          <Check
            label={t("oauthClients.att.recognized")}
            name="attRecognized"
            defaultChecked={att?.android?.requirePlayRecognized ?? true}
          />
        </fieldset>
        <fieldset className="gd-fieldset">
          <legend>{t("oauthClients.att.ios")}</legend>
          <Field
            label={t("oauthClients.att.teamId")}
            name="attTeam"
            maxLength={10}
            defaultValue={att?.ios?.teamId ?? ""}
          />
          <Field
            label={t("oauthClients.att.bundleId")}
            name="attBundle"
            maxLength={155}
            defaultValue={att?.ios?.bundleId ?? ""}
          />
          <Select
            label={t("oauthClients.att.env")}
            name="attEnv"
            defaultValue={att?.ios?.environment ?? "production"}
            options={[
              { value: "production", label: t("oauthClients.att.production") },
              { value: "development", label: t("oauthClients.att.development") },
            ]}
          />
        </fieldset>
        <button className="gd-button" type="submit" disabled={action.busy}>
          {t("oauthClients.att.save")}
        </button>
      </form>
    </Section>
  );
}

interface Once {
  readonly title: string;
  readonly secrets: readonly { readonly label: string; readonly value: string }[];
}

export function OAuthClientsPage() {
  const { api, can, tenantId, operatingTenant } = useSession();
  const { t } = useI18n();
  const [withDeleted, setWithDeleted] = useState(false);
  const list = useList(
    (c) =>
      api.get(
        tenantPath(tenantId, `/clients${query({ cursor: c, includeDeleted: withDeleted })}`),
        page(oauthClient),
      ),
    `oauth-clients:${tenantId}:${String(withDeleted)}`,
  );
  const [once, setOnce] = useState<Once | undefined>(undefined);
  const [selected, setSelected] = useState<OAuthClient | undefined>(undefined);
  // Tipo de aplicación y de cliente del alta (alimentan la validación en vivo de los redirects).
  const [appType, setAppType] = useState<ApplicationKind>("web");
  const [kind, setKind] = useState<"public" | "confidential">("public");
  const [formKey, setFormKey] = useState(0);
  const attrDefs = useAttributeDefs("client");
  const action = useAction();
  const base = (id: string): string => tenantPath(tenantId, `/clients/${encodeURIComponent(id)}`);

  async function create(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const type = text(data, "type") === "confidential" ? "confidential" : "public";
    const native = text(data, "appType") === "native";
    const method = text(data, "method");
    let publicJwk: unknown;
    const rawJwk = text(data, "jwk");
    if (rawJwk !== "") {
      try {
        publicJwk = JSON.parse(rawJwk);
      } catch {
        await action.run(() => Promise.reject(new SyntaxError("jwk")));
        return;
      }
    }
    const attributes = readAttributes(attrDefs, data, undefined);
    const ok = await action.run(async () => {
      const res = await api.post(tenantPath(tenantId, "/clients"), {
        name: text(data, "name"),
        type,
        tokenEndpointAuthMethod: method,
        grantTypes: checked(data, "grants"),
        redirectUris: lines(data, "redirects"),
        postLogoutRedirectUris: lines(data, "postLogout"),
        allowedOrigins: lines(data, "origins"),
        scopes: words(data, "scopes"),
        audiences: [
          ...new Set([...lines(data, "audiences"), ...checked(data, RESOURCE_ALLOW_FIELD)]),
        ],
        ...(native
          ? {
              applicationType: "native",
              ...(data.get("trusted") === "on" ? { trustedFirstParty: true } : {}),
            }
          : {}),
        requireConsent: data.get("consent") === "on",
        dpopRequired: data.get("dpop") === "on",
        cookieSession: data.get("cookie") === "on",
        ...(text(data, "profile") === "" ? {} : { tokenProfile: text(data, "profile") }),
        ...mfaBody(data),
        ...(publicJwk === undefined ? {} : { publicJwk }),
        ...(Object.keys(attributes).length > 0 ? { attributes } : {}),
      });
      const secret = str(record(res.body)?.secret);
      if (secret !== undefined) {
        setOnce({
          title: t("oauthClients.secretTitle"),
          secrets: [{ label: t("oauthClients.secretLabel"), value: secret }],
        });
      }
    }, t("oauthClients.created"));
    if (ok) {
      form.reset();
      setAppType("web");
      setKind("public");
      setFormKey((k) => k + 1);
      list.reload();
    }
  }

  const reload = (): void => {
    list.reload();
  };

  return (
    <>
      <ActionStatus action={action} />
      {once !== undefined && (
        <SecretOnce
          title={once.title}
          secrets={once.secrets}
          onDismiss={() => {
            setOnce(undefined);
          }}
        />
      )}
      <Section title={t("route.oauth-clients")}>
        <IncludeDeletedToggle checked={withDeleted} onChange={setWithDeleted} />
        <DataTable
          caption={t("oauthClients.caption", { tenant: operatingTenant.name })}
          list={list}
          rowKey={(c) => c.id}
          columns={[
            { header: t("integ.name"), cell: (c) => c.name },
            { header: "client_id", cell: (c) => <code>{c.clientId}</code> },
            { header: t("integ.type"), cell: (c) => c.type },
            { header: t("oauthClients.col.app"), cell: (c) => c.applicationType },
            { header: t("oauthClients.col.auth"), cell: (c) => c.tokenEndpointAuthMethod },
            {
              header: t("oauthClients.col.profile"),
              cell: (c) => c.tokenProfile ?? t("oauthClients.profile.tenant"),
            },
            { header: t("oauthClients.col.mfa"), cell: (c) => mfaSummary(t, c.mfa) },
            {
              header: t("oauthClients.col.att"),
              cell: (c) =>
                c.attestation === null ? t("oauthClients.att.off") : c.attestation.mode,
            },
            {
              header: "Grants",
              cell: (c) => c.grantTypes.map((g) => g.split(":").at(-1)).join(", "),
            },
            {
              header: t("integ.status"),
              cell: (c) => <StateBadge status={c.status} deletedAt={c.deletedAt} />,
            },
            {
              header: t("integ.actions"),
              cell: (c) => (
                <span className="gd-row-actions">
                  <LifecycleActions
                    name={c.name}
                    status={c.status}
                    deletedAt={c.deletedAt}
                    inactive="suspended"
                    canUpdate={can("clients:update")}
                    busy={action.busy}
                    onStatus={(status) => {
                      void action
                        .run(
                          async () => {
                            await api.patch(`${base(c.id)}/status`, { status });
                          },
                          status === "active"
                            ? t("oauthClients.activated")
                            : t("oauthClients.deactivated"),
                        )
                        .then(reload);
                    }}
                    onRestore={() => {
                      void action
                        .run(async () => {
                          await api.post(`${base(c.id)}/restore`);
                        }, t("oauthClients.restored"))
                        .then(reload);
                    }}
                  />
                  {c.deletedAt === null && can("clients:update") && (
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      onClick={() => {
                        setSelected(c);
                      }}
                    >
                      {t("oauthClients.credentialsOf", { name: c.name })}
                    </button>
                  )}
                  {c.deletedAt === null && can("clients:delete") && (
                    <ConfirmButton
                      label={t("oauthClients.deleteLabel", { name: c.name })}
                      onConfirm={() => {
                        void action
                          .run(async () => {
                            await api.delete(base(c.id));
                          }, t("oauthClients.deleted"))
                          .then(reload);
                      }}
                    />
                  )}
                </span>
              ),
            },
          ]}
        />
      </Section>
      {selected !== undefined && can("clients:update") && (
        <ClientMfa
          key={`mfa-${selected.id}`}
          client={selected}
          path={base(selected.id)}
          onChange={(c) => {
            setSelected(c);
            reload();
          }}
        />
      )}
      {selected?.deletedAt === null && can("clients:update") && (
        <ClientAccessForm
          key={`access-${selected.id}`}
          client={selected}
          path={base(selected.id)}
          onChange={(c) => {
            setSelected(c);
            reload();
          }}
        />
      )}
      {selected?.deletedAt === null &&
        selected.grantTypes.includes("client_credentials") &&
        can("clients:read") && (
          <ClientPermissionsView
            key={`perms-${selected.id}`}
            client={selected}
            path={base(selected.id)}
          />
        )}
      {selected?.applicationType === "native" &&
        selected.trustedFirstParty &&
        can("clients:update") && (
          <ClientAttestationForm
            key={`att-${selected.id}`}
            client={selected}
            path={base(selected.id)}
            onChange={(c) => {
              setSelected(c);
              reload();
            }}
          />
        )}
      {selected?.deletedAt === null && (
        <AttributesEditor
          key={`attrs-${selected.id}`}
          entity="client"
          path={`/clients/${encodeURIComponent(selected.id)}`}
          name={selected.name}
          current={selected.attributes}
          canWrite={can("clients:update")}
          onSaved={reload}
        />
      )}
      {selected !== undefined && (
        <Credentials
          key={selected.id}
          client={selected}
          path={base(selected.id)}
          onChange={(c) => {
            setSelected(c);
            reload();
          }}
          onOnce={setOnce}
        />
      )}
      {can("clients:create") && (
        <Section title={t("oauthClients.new")}>
          <form
            key={formKey}
            onSubmit={(e) => {
              void create(e);
            }}
            noValidate
          >
            <Field label={t("oauthClients.name")} name="name" maxLength={120} required />
            <Select
              label={t("oauthClients.method")}
              name="method"
              options={AUTH_METHODS.map((m) => ({ value: m, label: m }))}
              defaultValue="none"
            />
            <fieldset className="gd-fieldset">
              <legend>{t("oauthClients.grants")}</legend>
              {GRANTS.map((g) => (
                <Check
                  key={g}
                  label={g.split(":").at(-1) ?? g}
                  name="grants"
                  value={g}
                  defaultChecked={g === DEFAULT_GRANT}
                />
              ))}
            </fieldset>
            <ClientRedirectFields
              appType={appType}
              onAppType={setAppType}
              kind={kind}
              onKind={setKind}
            />
            <Area label={t("oauthClients.origins")} name="origins" />
            <Field label={t("oauthClients.scopes")} name="scopes" />
            <Area label={t("oauthClients.audiences")} name="audiences" />
            <ResourceAllowlist />
            <Area label={t("oauthClients.jwk")} name="jwk" hint={t("oauthClients.jwkHint")} />
            <Check
              key={`consent-${appType}`}
              label={t("oauthClients.consent")}
              name="consent"
              defaultChecked={appType === "native"}
            />
            {appType === "native" && (
              <Check
                label={t("oauthClients.trusted")}
                name="trusted"
                help={t("help.oauth.trusted")}
              />
            )}
            <Check label={t("oauthClients.dpop")} name="dpop" />
            <Check label={t("oauthClients.cookie")} name="cookie" />
            <Select
              label={t("oauthClients.profileLabel")}
              name="profile"
              defaultValue=""
              options={tokenProfiles(t)}
            />
            <p className="gd-hint">{t("oauthClients.profileHint")}</p>
            <Select
              label={t("oauthClients.mfa.label")}
              name="mfaMode"
              help={t("help.mfa.policy")}
              defaultValue=""
              options={mfaModeOptions(t)}
            />
            <MfaFactorChecks />
            <AttributeFields defs={attrDefs} />
            <button className="gd-button" type="submit" disabled={action.busy}>
              {t("oauthClients.createButton")}
            </button>
          </form>
        </Section>
      )}
    </>
  );
}

/** Secretos y claves del cliente seleccionado: rotar, agregar y retirar. */
function Credentials(props: {
  readonly client: OAuthClient;
  readonly path: string;
  readonly onChange: (c: OAuthClient) => void;
  readonly onOnce: (o: Once) => void;
}) {
  const { api } = useSession();
  const { t, when } = useI18n();
  const { client, path } = props;
  const action = useAction();
  const usesSecret = SECRET_METHODS.includes(client.tokenEndpointAuthMethod);
  const usesJwk = client.tokenEndpointAuthMethod === "private_key_jwt";

  const apply = (body: unknown): void => {
    const next = oauthClient(body);
    if (next !== undefined) props.onChange(next);
  };

  async function rotate(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const grace = Number(text(new FormData(event.currentTarget), "grace") || "0");
    await action.run(async () => {
      const res = await api.post(`${path}/secret`, { graceSeconds: grace });
      const secret = str(record(res.body)?.secret);
      if (secret !== undefined) {
        props.onOnce({
          title: t("oauthClients.secretNewTitle"),
          secrets: [{ label: t("oauthClients.secretLabel"), value: secret }],
        });
      }
      apply(res.body);
    }, t("oauthClients.rotated"));
  }

  async function addJwk(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    let jwk: unknown;
    try {
      jwk = JSON.parse(text(new FormData(form), "jwk"));
    } catch {
      await action.run(() => Promise.reject(new SyntaxError("jwk")));
      return;
    }
    const ok = await action.run(async () => {
      const res = await api.post(`${path}/jwks`, { publicJwk: jwk });
      apply(res.body);
    }, t("oauthClients.keyAdded"));
    if (ok) form.reset();
  }

  return (
    <Section title={t("oauthClients.credentialsOf", { name: client.name })}>
      <ActionStatus action={action} />
      {usesSecret && (
        <>
          <TableScroll>
            <table className="gd-table">
              <caption>{t("oauthClients.secrets")}</caption>
              <thead>
                <tr>
                  <th scope="col">{t("oauthClients.generation")}</th>
                  <th scope="col">{t("oauthClients.endsIn")}</th>
                  <th scope="col">{t("integ.status")}</th>
                  <th scope="col">{t("oauthClients.validUntil")}</th>
                </tr>
              </thead>
              <tbody>
                {client.secrets.map((s) => (
                  <tr key={s.generation}>
                    <td>{s.generation}</td>
                    <td>
                      <code>…{s.hint}</code>
                    </td>
                    <td>{s.status}</td>
                    <td>{when(s.graceUntil)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableScroll>
          <form
            onSubmit={(e) => {
              void rotate(e);
            }}
            noValidate
          >
            <Field
              label={t("oauthClients.grace")}
              name="grace"
              type="number"
              min={0}
              max={2592000}
              defaultValue={0}
            />
            <button className="gd-button" type="submit" disabled={action.busy}>
              {t("oauthClients.rotate")}
            </button>
          </form>
        </>
      )}
      {usesJwk && (
        <>
          <TableScroll>
            <table className="gd-table">
              <caption>{t("oauthClients.publicKeys")}</caption>
              <thead>
                <tr>
                  <th scope="col">kid</th>
                  <th scope="col">{t("oauthClients.alg")}</th>
                  <th scope="col">{t("integ.status")}</th>
                  <th scope="col">{t("oauthClients.expires")}</th>
                  <th scope="col">{t("integ.actions")}</th>
                </tr>
              </thead>
              <tbody>
                {client.jwks.map((k) => (
                  <tr key={k.kid}>
                    <td>
                      <code>{k.kid}</code>
                    </td>
                    <td>{k.alg}</td>
                    <td>{k.status}</td>
                    <td>{when(k.expiresAt)}</td>
                    <td>
                      {k.status === "active" && (
                        <ConfirmButton
                          label={t("oauthClients.retireLabel", { kid: k.kid })}
                          onConfirm={() => {
                            void action.run(async () => {
                              const res = await api.post(
                                `${path}/jwks/${encodeURIComponent(k.kid)}/retire`,
                                {},
                              );
                              apply(res.body);
                            }, t("oauthClients.retired"));
                          }}
                        />
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableScroll>
          <form
            onSubmit={(e) => {
              void addJwk(e);
            }}
            noValidate
          >
            <Area label={t("oauthClients.newKey")} name="jwk" rows={4} />
            <button className="gd-button" type="submit" disabled={action.busy}>
              {t("oauthClients.addKey")}
            </button>
          </form>
        </>
      )}
      {!usesSecret && !usesJwk && <p className="gd-hint">{t("oauthClients.noCredentials")}</p>}
    </Section>
  );
}
