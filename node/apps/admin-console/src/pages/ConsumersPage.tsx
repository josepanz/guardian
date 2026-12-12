// Consumers (sistemas que llaman) y sources (sistemas que exponen APIs) del tenant.
import type { SyntheticEvent } from "react";
import { page } from "../api/parse";
import { consumer, m2mSource } from "../api/models";
import { tenantPath } from "../api/http";
import { ActionStatus, ConfirmButton, DataTable, Field, Section } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useSession } from "../state/session";

const q = (c: string | undefined): string =>
  c === undefined ? "" : `?cursor=${encodeURIComponent(c)}`;

export function ConsumersPage() {
  const { api, can, tenantId } = useSession();
  const consumers = useList(
    (c) => api.get(tenantPath(tenantId, `/consumers${q(c)}`), page(consumer)),
    `consumers:${tenantId}`,
  );
  const sources = useList(
    (c) => api.get(tenantPath(tenantId, `/sources${q(c)}`), page(m2mSource)),
    `sources:${tenantId}`,
  );
  const action = useAction();

  async function create(
    event: SyntheticEvent<HTMLFormElement>,
    kind: "consumers" | "sources",
  ): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const name = data.get("name");
    const extra = data.get("extra");
    if (typeof name !== "string") return;
    const ok = await action.run(
      async () => {
        await api.post(tenantPath(tenantId, `/${kind}`), {
          name: name.trim(),
          ...(typeof extra === "string" && extra.trim() !== ""
            ? kind === "sources"
              ? { audience: extra.trim() }
              : { description: extra.trim() }
            : {}),
        });
      },
      kind === "consumers" ? "Consumer creado." : "Source creado.",
    );
    if (ok) {
      form.reset();
      (kind === "consumers" ? consumers : sources).reload();
    }
  }

  return (
    <>
      <ActionStatus action={action} />
      <Section title="Consumers">
        <DataTable
          caption="Consumers"
          list={consumers}
          rowKey={(c) => c.id}
          columns={[
            { header: "Nombre", cell: (c) => c.name },
            { header: "Descripción", cell: (c) => c.description ?? "—" },
            { header: "Estado", cell: (c) => c.status },
            {
              header: "Acciones",
              cell: (c) =>
                can("consumers:delete") ? (
                  <ConfirmButton
                    label={`Eliminar consumer ${c.name}`}
                    onConfirm={() => {
                      void action
                        .run(async () => {
                          await api.delete(
                            tenantPath(tenantId, `/consumers/${encodeURIComponent(c.id)}`),
                          );
                        }, "Consumer eliminado.")
                        .then(consumers.reload);
                    }}
                  />
                ) : null,
            },
          ]}
        />
        {can("consumers:create") && (
          <form
            onSubmit={(e) => {
              void create(e, "consumers");
            }}
            noValidate
          >
            <Field label="Nombre del consumer" name="name" maxLength={64} required />
            <Field label="Descripción del consumer" name="extra" maxLength={500} />
            <button type="submit" disabled={action.busy}>
              Crear consumer
            </button>
          </form>
        )}
      </Section>
      <Section title="Sources">
        <DataTable
          caption="Sources"
          list={sources}
          rowKey={(s) => s.id}
          columns={[
            { header: "Nombre", cell: (s) => s.name },
            { header: "Audiencia", cell: (s) => <code>{s.audience}</code> },
            { header: "Estado", cell: (s) => s.status },
            {
              header: "Acciones",
              cell: (s) =>
                can("sources:delete") ? (
                  <ConfirmButton
                    label={`Eliminar source ${s.name}`}
                    onConfirm={() => {
                      void action
                        .run(async () => {
                          await api.delete(
                            tenantPath(tenantId, `/sources/${encodeURIComponent(s.id)}`),
                          );
                        }, "Source eliminado.")
                        .then(sources.reload);
                    }}
                  />
                ) : null,
            },
          ]}
        />
        {can("sources:create") && (
          <form
            onSubmit={(e) => {
              void create(e, "sources");
            }}
            noValidate
          >
            <Field label="Nombre del source" name="name" maxLength={64} required />
            <Field label="Audiencia del source" name="extra" maxLength={512} required />
            <button type="submit" disabled={action.busy}>
              Crear source
            </button>
          </form>
        )}
      </Section>
    </>
  );
}
