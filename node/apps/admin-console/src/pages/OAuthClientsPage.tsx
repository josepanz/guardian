// Clientes OAuth del tenant: alta con redirect URIs exactas (sin comodines), grants permitidos y método
// de autenticación; el secreto de un cliente confidencial se muestra UNA vez (alta o rotación) y las
// claves públicas de `private_key_jwt` se agregan y retiran (con gracia opcional). Borrado lógico con
// restore (vuelve suspendido y sin credenciales). Crear, cambiar y rotar exige step-up. Los clientes de un
// API Client no aparecen: se administran en "Clients".
import { useState, type SyntheticEvent } from "react";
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
  stateLabel,
  when,
} from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useSession } from "../state/session";
import { AUTH_METHODS, DEFAULT_GRANT, GRANTS, SECRET_METHODS } from "./oauth-grants";

const TOKEN_PROFILES = [
  { value: "", label: "Hereda el del tenant" },
  { value: "classic", label: "classic (ES256)" },
  { value: "hybrid", label: "hybrid (ES256 + ML-DSA-65)" },
  { value: "pq", label: "pq (ML-DSA-65)" },
] as const;

interface Once {
  readonly title: string;
  readonly secrets: readonly { readonly label: string; readonly value: string }[];
}

export function OAuthClientsPage() {
  const { api, can, tenantId } = useSession();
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
  const action = useAction();
  const base = (id: string): string => tenantPath(tenantId, `/clients/${encodeURIComponent(id)}`);

  async function create(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const type = text(data, "type") === "confidential" ? "confidential" : "public";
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
        audiences: lines(data, "audiences"),
        requireConsent: data.get("consent") === "on",
        dpopRequired: data.get("dpop") === "on",
        cookieSession: data.get("cookie") === "on",
        ...(text(data, "profile") === "" ? {} : { tokenProfile: text(data, "profile") }),
        ...(publicJwk === undefined ? {} : { publicJwk }),
      });
      const secret = str(record(res.body)?.secret);
      if (secret !== undefined) {
        setOnce({
          title: "Secreto del cliente",
          secrets: [{ label: "secreto", value: secret }],
        });
      }
    }, "Cliente creado.");
    if (ok) {
      form.reset();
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
      <Section title="Clientes OAuth">
        <IncludeDeletedToggle checked={withDeleted} onChange={setWithDeleted} />
        <DataTable
          caption={`Clientes OAuth de ${tenantId}`}
          list={list}
          rowKey={(c) => c.id}
          columns={[
            { header: "Nombre", cell: (c) => c.name },
            { header: "client_id", cell: (c) => <code>{c.clientId}</code> },
            { header: "Tipo", cell: (c) => c.type },
            { header: "Autenticación", cell: (c) => c.tokenEndpointAuthMethod },
            { header: "Perfil de firma", cell: (c) => c.tokenProfile ?? "del tenant" },
            {
              header: "Grants",
              cell: (c) => c.grantTypes.map((g) => g.split(":").at(-1)).join(", "),
            },
            { header: "Estado", cell: (c) => stateLabel(c.status, c.deletedAt) },
            {
              header: "Acciones",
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
                          status === "active" ? "Cliente activado." : "Cliente inactivado.",
                        )
                        .then(reload);
                    }}
                    onRestore={() => {
                      void action
                        .run(async () => {
                          await api.post(`${base(c.id)}/restore`);
                        }, "Cliente restaurado: queda suspendido y sin credenciales.")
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
                      Credenciales de {c.name}
                    </button>
                  )}
                  {c.deletedAt === null && can("clients:delete") && (
                    <ConfirmButton
                      label={`Eliminar cliente ${c.name}`}
                      onConfirm={() => {
                        void action
                          .run(async () => {
                            await api.delete(base(c.id));
                          }, "Cliente eliminado: se revocaron sus credenciales.")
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
        <Section title="Nuevo cliente">
          <form
            onSubmit={(e) => {
              void create(e);
            }}
            noValidate
          >
            <Field label="Nombre del cliente" name="name" maxLength={120} required />
            <Select
              label="Tipo de cliente"
              name="type"
              options={[
                { value: "public", label: "público (SPA o móvil, con PKCE)" },
                { value: "confidential", label: "confidencial (servidor)" },
              ]}
            />
            <Select
              label="Autenticación en el token endpoint"
              name="method"
              options={AUTH_METHODS.map((m) => ({ value: m, label: m }))}
              defaultValue="none"
            />
            <fieldset className="gd-fieldset">
              <legend>Grants permitidos</legend>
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
            <Area
              label="Redirect URIs (una por línea)"
              name="redirects"
              hint="Coincidencia exacta: sin comodines, https (http solo a localhost fuera de producción)."
            />
            <Area label="Post-logout redirect URIs (una por línea)" name="postLogout" />
            <Area label="Orígenes permitidos para CORS (uno por línea)" name="origins" />
            <Field label="Scopes (separados por espacio)" name="scopes" />
            <Area label="Audiencias (una por línea)" name="audiences" />
            <Area
              label="Clave pública inicial (JWK, solo private_key_jwt)"
              name="jwk"
              hint="Opcional: la parte privada se rechaza. También se puede agregar después."
            />
            <Check label="Pedir consentimiento" name="consent" />
            <Check label="Exigir DPoP" name="dpop" />
            <Check label="Sesión BFF (cookies, solo públicos)" name="cookie" />
            <Select
              label="Perfil de firma de tokens"
              name="profile"
              defaultValue=""
              options={TOKEN_PROFILES}
            />
            <p className="gd-hint">
              Hybrid y pq usan claves post-cuánticas (ML-DSA-65): los tokens pesan 4 a 6 KB y los
              verificadores deben conocer el perfil. No se combinan con sesión BFF.
            </p>
            <button className="gd-button" type="submit" disabled={action.busy}>
              Crear cliente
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
          title: "Secreto nuevo",
          secrets: [{ label: "secreto", value: secret }],
        });
      }
      apply(res.body);
    }, "Secreto rotado.");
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
    }, "Clave agregada.");
    if (ok) form.reset();
  }

  return (
    <Section title={`Credenciales de ${client.name}`}>
      <ActionStatus action={action} />
      {usesSecret && (
        <>
          <table className="gd-table">
            <caption>Secretos</caption>
            <thead>
              <tr>
                <th scope="col">Generación</th>
                <th scope="col">Termina en</th>
                <th scope="col">Estado</th>
                <th scope="col">Vale hasta</th>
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
          <form
            onSubmit={(e) => {
              void rotate(e);
            }}
            noValidate
          >
            <Field
              label="Gracia del secreto anterior (segundos, 0 = revocarlo ya)"
              name="grace"
              type="number"
              min={0}
              max={2592000}
              defaultValue={0}
            />
            <button className="gd-button" type="submit" disabled={action.busy}>
              Rotar secreto
            </button>
          </form>
        </>
      )}
      {usesJwk && (
        <>
          <table className="gd-table">
            <caption>Claves públicas</caption>
            <thead>
              <tr>
                <th scope="col">kid</th>
                <th scope="col">Algoritmo</th>
                <th scope="col">Estado</th>
                <th scope="col">Vence</th>
                <th scope="col">Acciones</th>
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
                        label={`Retirar clave ${k.kid}`}
                        onConfirm={() => {
                          void action.run(async () => {
                            const res = await api.post(
                              `${path}/jwks/${encodeURIComponent(k.kid)}/retire`,
                              {},
                            );
                            apply(res.body);
                          }, "Clave retirada.");
                        }}
                      />
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <form
            onSubmit={(e) => {
              void addJwk(e);
            }}
            noValidate
          >
            <Area label="Nueva clave pública (JWK)" name="jwk" rows={4} />
            <button className="gd-button" type="submit" disabled={action.busy}>
              Agregar clave
            </button>
          </form>
        </>
      )}
      {!usesSecret && !usesJwk && (
        <p className="gd-hint">Un cliente público no tiene credenciales.</p>
      )}
    </Section>
  );
}
