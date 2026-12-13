// Sitios de captcha del tenant. La secreta del sitio se muestra UNA vez (alta y rotación); la
// sitekey es pública y se puede rotar con gracia. La secreta del proveedor del modo gateway no se
// devuelve nunca.
import { useState, type SyntheticEvent } from "react";
import { page, record, str } from "../api/parse";
import { captchaSite } from "../api/models";
import { query, tenantPath } from "../api/http";
import {
  ActionStatus,
  ConfirmButton,
  DataTable,
  Field,
  IncludeDeletedToggle,
  LifecycleActions,
  SecretOnce,
  Section,
  stateLabel,
  when,
} from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useSession } from "../state/session";

export function CaptchaPage() {
  const { api, can, tenantId } = useSession();
  const [withDeleted, setWithDeleted] = useState(false);
  const list = useList(
    (c) =>
      api.get(
        tenantPath(tenantId, `/captcha-sites${query({ cursor: c, includeDeleted: withDeleted })}`),
        page(captchaSite),
      ),
    `captcha:${tenantId}:${String(withDeleted)}`,
  );
  const [secret, setSecret] = useState<{ title: string; value: string } | undefined>(undefined);
  const action = useAction();

  async function submitCreate(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const name = data.get("name");
    const hosts = data.get("hosts");
    if (typeof name !== "string" || typeof hosts !== "string") return;
    const ok = await action.run(async () => {
      const res = await api.post(tenantPath(tenantId, "/captcha-sites"), {
        name: name.trim(),
        allowedHosts: hosts.split(/[\s,]+/).filter((h) => h !== ""),
      });
      const value = str(record(res.body)?.secret);
      if (value !== undefined) setSecret({ title: `Secreta del sitio ${name.trim()}`, value });
    }, "Sitio creado.");
    if (ok) {
      form.reset();
      list.reload();
    }
  }

  const base = (id: string): string =>
    tenantPath(tenantId, `/captcha-sites/${encodeURIComponent(id)}`);

  return (
    <>
      {secret !== undefined && (
        <SecretOnce
          title={secret.title}
          secrets={[{ label: "Secreta", value: secret.value }]}
          onDismiss={() => {
            setSecret(undefined);
          }}
        />
      )}
      <ActionStatus action={action} />
      <Section title="Sitios de captcha">
        <IncludeDeletedToggle checked={withDeleted} onChange={setWithDeleted} />
        <DataTable
          caption={`Sitios de ${tenantId}`}
          list={list}
          rowKey={(s) => s.id}
          columns={[
            { header: "Nombre", cell: (s) => s.name },
            { header: "Sitekey", cell: (s) => <code>{s.siteKey}</code> },
            { header: "Hosts", cell: (s) => s.allowedHosts.join(", ") },
            { header: "Estado", cell: (s) => stateLabel(s.status, s.deletedAt) },
            { header: "Gracia de la secreta", cell: (s) => when(s.secretGraceUntil) },
            {
              header: "Acciones",
              cell: (s) =>
                can("captcha:update") ? (
                  <span className="gd-row-actions">
                    <LifecycleActions
                      name={s.name}
                      status={s.status}
                      deletedAt={s.deletedAt}
                      inactive="suspended"
                      canUpdate
                      busy={action.busy}
                      onStatus={(status) => {
                        void action
                          .run(
                            async () => {
                              await api.patch(base(s.id), { status });
                            },
                            status === "active" ? "Sitio activado." : "Sitio inactivado.",
                          )
                          .then(list.reload);
                      }}
                      onRestore={() => {
                        void action
                          .run(async () => {
                            await api.post(`${base(s.id)}/restore`, {});
                          }, "Sitio restaurado.")
                          .then(list.reload);
                      }}
                    />
                    {s.deletedAt === null && (
                      <>
                        <button
                          type="button"
                          className="gd-button gd-button--secondary"
                          disabled={action.busy}
                          onClick={() => {
                            void action
                              .run(async () => {
                                const res = await api.post(`${base(s.id)}/rotate-secret`, {});
                                const value = str(record(res.body)?.secret);
                                if (value !== undefined)
                                  setSecret({ title: `Secreta nueva de ${s.name}`, value });
                              }, "Secreta rotada.")
                              .then(list.reload);
                          }}
                        >
                          Rotar secreta de {s.name}
                        </button>
                        <button
                          type="button"
                          className="gd-button gd-button--secondary"
                          disabled={action.busy}
                          onClick={() => {
                            void action
                              .run(async () => {
                                await api.post(`${base(s.id)}/rotate-sitekey`, {});
                              }, "Sitekey rotada.")
                              .then(list.reload);
                          }}
                        >
                          Rotar sitekey de {s.name}
                        </button>
                      </>
                    )}
                    {s.deletedAt === null && can("captcha:delete") && (
                      <ConfirmButton
                        label={`Eliminar sitio ${s.name}`}
                        onConfirm={() => {
                          void action
                            .run(async () => {
                              await api.delete(base(s.id));
                            }, "Sitio eliminado.")
                            .then(list.reload);
                        }}
                      />
                    )}
                  </span>
                ) : null,
            },
          ]}
        />
      </Section>
      {can("captcha:create") && (
        <Section title="Nuevo sitio">
          <form
            onSubmit={(e) => {
              void submitCreate(e);
            }}
            noValidate
          >
            <Field label="Nombre del sitio" name="name" maxLength={100} required />
            <Field label="Hosts permitidos (separados por coma)" name="hosts" required />
            <button className="gd-button" type="submit" disabled={action.busy}>
              Crear sitio
            </button>
          </form>
        </Section>
      )}
    </>
  );
}
