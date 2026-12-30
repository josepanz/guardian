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
  StateBadge,
} from "../components/ui";
import { useI18n } from "../i18n/I18nProvider";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useSession } from "../state/session";

const ALGS = ["ES256", "EdDSA", "RS256"] as const;

export function TrustedIssuersPage() {
  const { api, can, tenantId, operatingTenant } = useSession();
  const { t } = useI18n();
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
      current === undefined ? t("issuers.registered") : t("issuers.updated"),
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
          label={t("issuers.issuerField")}
          name="issuer"
          hint={t("issuers.issuerHint")}
          required
        />
      )}
      <Area
        label={current === undefined ? t("issuers.jwksNew") : t("issuers.jwksReplace")}
        name="jwks"
        rows={5}
        hint={current === undefined ? undefined : t("issuers.jwksHint")}
      />
      <fieldset className="gd-fieldset">
        <legend>{t("issuers.allowedAlgs")}</legend>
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
        label={t("issuers.allowedAudiences")}
        name="audiences"
        defaultValue={current?.allowedAudiences.join("\n")}
      />
      <Area
        label={t("issuers.allowedClients")}
        name="clients"
        defaultValue={current?.allowedClientIds.join("\n")}
        hint={t("issuers.allowedClientsHint")}
      />
      <Field
        label={t("issuers.subject")}
        name="subject"
        defaultValue={current?.subjectClaim ?? "sub"}
      />
      <button className="gd-button" type="submit" disabled={action.busy}>
        {current === undefined ? t("issuers.register") : t("issuers.save")}
      </button>
    </form>
  );

  return (
    <>
      <ActionStatus action={action} />
      <Section title={t("route.trusted-issuers")}>
        <IncludeDeletedToggle checked={withDeleted} onChange={setWithDeleted} />
        <DataTable
          caption={t("issuers.caption", { tenant: operatingTenant.name })}
          list={list}
          rowKey={(i) => i.id}
          columns={[
            { header: t("issuers.issuer"), cell: (i) => <code>{i.issuer}</code> },
            { header: t("issuers.algs"), cell: (i) => i.allowedAlgs.join(", ") },
            { header: t("issuers.keys"), cell: (i) => i.keyCount },
            { header: t("issuers.audiences"), cell: (i) => i.allowedAudiences.length },
            {
              header: t("integ.status"),
              cell: (i) => <StateBadge status={i.status} deletedAt={i.deletedAt} />,
            },
            {
              header: t("integ.actions"),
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
                          status === "active" ? t("issuers.activated") : t("issuers.deactivated"),
                        )
                        .then(reload);
                    }}
                    onRestore={() => {
                      void action
                        .run(async () => {
                          await api.post(`${base(i.id)}/restore`);
                        }, t("issuers.restored"))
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
                      {t("issuers.editLabel", { issuer: i.issuer })}
                    </button>
                  )}
                  {i.deletedAt === null && can("trusted-issuers:delete") && (
                    <ConfirmButton
                      label={t("issuers.deleteLabel", { issuer: i.issuer })}
                      onConfirm={() => {
                        void action
                          .run(async () => {
                            await api.delete(base(i.id));
                          }, t("issuers.deleted"))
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
        <Section title={t("issuers.editLabel", { issuer: editing.issuer })}>
          {form(editing)}
        </Section>
      )}
      {can("trusted-issuers:create") && (
        <Section title={t("issuers.new")}>{form(undefined)}</Section>
      )}
    </>
  );
}
