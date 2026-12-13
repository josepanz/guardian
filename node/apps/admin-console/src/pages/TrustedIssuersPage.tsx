// Emisores de confianza (token exchange y jwt-bearer) del tenant. La JWKS se registra completa y solo
// con claves públicas (no se descarga nada: el servidor no hace fetch del emisor); rotarla es reemplazar
// el juego. Cada algoritmo permitido necesita una clave compatible y al menos una audiencia. Registrar o
// cambiar la confianza en un tercero exige step-up. Borrado lógico con restore (vuelve suspendido).
import { useState, type SyntheticEvent } from "react";
import { checked, lines, text } from "../api/forms";
import { trustedIssuer, type TrustedIssuer } from "../api/models";
import { page } from "../api/parse";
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
  stateLabel,
} from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useSession } from "../state/session";

const ALGS = ["ES256", "EdDSA", "RS256"] as const;

export function TrustedIssuersPage() {
  const { api, can, tenantId } = useSession();
  const [withDeleted, setWithDeleted] = useState(false);
  const list = useList(
    (c) =>
      api.get(
        tenantPath(
          tenantId,
          `/trusted-issuers${query({ cursor: c, includeDeleted: withDeleted })}`,
        ),
        page(trustedIssuer),
      ),
    `trusted-issuers:${tenantId}:${String(withDeleted)}`,
  );
  const [editing, setEditing] = useState<TrustedIssuer | undefined>(undefined);
  const action = useAction();
  const base = (id: string): string =>
    tenantPath(tenantId, `/trusted-issuers/${encodeURIComponent(id)}`);
  const reload = (): void => {
    list.reload();
  };

  /** Cuerpo común: lo que se dejó vacío al editar se conserva (PATCH solo manda lo completado). */
  function body(data: FormData, editingExisting: boolean): Record<string, unknown> | undefined {
    const out: Record<string, unknown> = {};
    const rawJwks = text(data, "jwks");
    if (rawJwks !== "") {
      try {
        out.jwks = JSON.parse(rawJwks);
      } catch {
        return undefined;
      }
    }
    const algs = checked(data, "algs");
    if (!editingExisting || algs.length > 0) out.allowedAlgs = algs;
    const auds = lines(data, "audiences");
    if (!editingExisting || auds.length > 0) out.allowedAudiences = auds;
    const clients = lines(data, "clients");
    if (!editingExisting || clients.length > 0) out.allowedClientIds = clients;
    const subject = text(data, "subject");
    if (subject !== "") out.subjectClaim = subject;
    return out;
  }

  async function submit(
    event: SyntheticEvent<HTMLFormElement>,
    current: TrustedIssuer | undefined,
  ): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const payload = body(data, current !== undefined);
    if (payload === undefined) {
      await action.run(() => Promise.reject(new SyntaxError("jwks")));
      return;
    }
    const ok = await action.run(
      async () => {
        if (current === undefined) {
          await api.post(tenantPath(tenantId, "/trusted-issuers"), {
            issuer: text(data, "issuer"),
            ...payload,
          });
        } else {
          await api.patch(base(current.id), payload);
        }
      },
      current === undefined ? "Emisor registrado." : "Emisor actualizado.",
    );
    if (ok) {
      form.reset();
      setEditing(undefined);
      reload();
    }
  }

  const form = (current: TrustedIssuer | undefined) => (
    <form
      key={current?.id ?? "nuevo"}
      onSubmit={(e) => {
        void submit(e, current);
      }}
      noValidate
    >
      {current === undefined && (
        <Field
          label="Emisor (iss)"
          name="issuer"
          hint="URL https sin query ni fragmento; coincide con el claim iss de sus tokens."
          required
        />
      )}
      <Area
        label={
          current === undefined ? "JWKS (JSON, solo claves públicas)" : "Reemplazar la JWKS (JSON)"
        }
        name="jwks"
        rows={5}
        hint={
          current === undefined
            ? undefined
            : "Vacío conserva la actual. Es el juego completo: lo que falte deja de ser aceptado."
        }
      />
      <fieldset className="gd-fieldset">
        <legend>Algoritmos permitidos</legend>
        {ALGS.map((a) => (
          <Check
            key={a}
            label={a}
            name="algs"
            value={a}
            defaultChecked={current === undefined ? a === "ES256" : current.allowedAlgs.includes(a)}
          />
        ))}
      </fieldset>
      <Area
        label="Audiencias aceptadas (una por línea)"
        name="audiences"
        defaultValue={current?.allowedAudiences.join("\n")}
      />
      <Area
        label="client_id autorizados a presentar sus tokens (uno por línea)"
        name="clients"
        defaultValue={current?.allowedClientIds.join("\n")}
        hint="Solo clientes de este tenant."
      />
      <Field
        label="Claim del sujeto"
        name="subject"
        defaultValue={current?.subjectClaim ?? "sub"}
      />
      <button className="gd-button" type="submit" disabled={action.busy}>
        {current === undefined ? "Registrar emisor" : "Guardar emisor"}
      </button>
    </form>
  );

  return (
    <>
      <ActionStatus action={action} />
      <Section title="Emisores de confianza">
        <IncludeDeletedToggle checked={withDeleted} onChange={setWithDeleted} />
        <DataTable
          caption={`Emisores de confianza de ${tenantId}`}
          list={list}
          rowKey={(i) => i.id}
          columns={[
            { header: "Emisor", cell: (i) => <code>{i.issuer}</code> },
            { header: "Algoritmos", cell: (i) => i.allowedAlgs.join(", ") },
            { header: "Claves", cell: (i) => i.keyCount },
            { header: "Audiencias", cell: (i) => i.allowedAudiences.length },
            { header: "Estado", cell: (i) => stateLabel(i.status, i.deletedAt) },
            {
              header: "Acciones",
              cell: (i) => (
                <span className="gd-row-actions">
                  <LifecycleActions
                    name={i.issuer}
                    status={i.status}
                    deletedAt={i.deletedAt}
                    inactive="suspended"
                    canUpdate={can("trusted-issuers:update")}
                    busy={action.busy}
                    onStatus={(status) => {
                      void action
                        .run(
                          async () => {
                            await api.patch(`${base(i.id)}/status`, { status });
                          },
                          status === "active" ? "Emisor activado." : "Emisor inactivado.",
                        )
                        .then(reload);
                    }}
                    onRestore={() => {
                      void action
                        .run(async () => {
                          await api.post(`${base(i.id)}/restore`);
                        }, "Emisor restaurado: queda suspendido.")
                        .then(reload);
                    }}
                  />
                  {i.deletedAt === null && can("trusted-issuers:update") && (
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      onClick={() => {
                        setEditing(i);
                        action.reset();
                      }}
                    >
                      Editar {i.issuer}
                    </button>
                  )}
                  {i.deletedAt === null && can("trusted-issuers:delete") && (
                    <ConfirmButton
                      label={`Eliminar emisor ${i.issuer}`}
                      onConfirm={() => {
                        void action
                          .run(async () => {
                            await api.delete(base(i.id));
                          }, "Emisor eliminado.")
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
      {editing !== undefined && (
        <Section title={`Editar ${editing.issuer}`}>{form(editing)}</Section>
      )}
      {can("trusted-issuers:create") && <Section title="Nuevo emisor">{form(undefined)}</Section>}
    </>
  );
}
