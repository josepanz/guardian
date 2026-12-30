// Consumers (sistemas que llaman) y sources (sistemas que exponen APIs) del tenant.
import { useState, type SyntheticEvent } from "react";
import { page } from "../api/parse";
import { consumer, m2mSource } from "../api/models";
import { query, tenantPath } from "../api/http";
import {
  ActionStatus,
  ConfirmButton,
  DataTable,
  Field,
  IncludeDeletedToggle,
  LifecycleActions,
  Section,
  StateBadge,
} from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";
import { Tour } from "../tour/Tour";

export function ConsumersPage() {
  const { api, can, tenantId } = useSession();
  const { t } = useI18n();
  const [withDeleted, setWithDeleted] = useState(false);
  const consumers = useList(
    (c) =>
      api.get(
        tenantPath(tenantId, `/consumers${query({ cursor: c, includeDeleted: withDeleted })}`),
        page(consumer),
      ),
    `consumers:${tenantId}:${String(withDeleted)}`,
  );
  const sources = useList(
    (c) =>
      api.get(
        tenantPath(tenantId, `/sources${query({ cursor: c, includeDeleted: withDeleted })}`),
        page(m2mSource),
      ),
    `sources:${tenantId}:${String(withDeleted)}`,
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
      kind === "consumers" ? t("consumers.created") : t("consumers.sourceCreated"),
    );
    if (ok) {
      form.reset();
      (kind === "consumers" ? consumers : sources).reload();
    }
  }

  return (
    <>
      <ActionStatus action={action} />
      <Section title={t("route.consumers")} tour="consumers-list">
        <Tour id="consumers" />
        <IncludeDeletedToggle checked={withDeleted} onChange={setWithDeleted} />
        <DataTable
          caption={t("route.consumers")}
          list={consumers}
          rowKey={(c) => c.id}
          columns={[
            { header: t("consumers.col.name"), cell: (c) => c.name },
            {
              header: t("consumers.col.description"),
              cell: (c) => c.description ?? t("common.none"),
            },
            {
              header: t("consumers.col.status"),
              cell: (c) => <StateBadge status={c.status} deletedAt={c.deletedAt} />,
            },
            {
              header: t("identity.actions"),
              cell: (c) => (
                <span className="gd-row-actions">
                  <LifecycleActions
                    name={t("consumers.name", { name: c.name })}
                    status={c.status}
                    deletedAt={c.deletedAt}
                    inactive="suspended"
                    canUpdate={can("consumers:update")}
                    busy={action.busy}
                    onStatus={(status) => {
                      void action
                        .run(
                          async () => {
                            await api.patch(
                              tenantPath(tenantId, `/consumers/${encodeURIComponent(c.id)}`),
                              { status },
                            );
                          },
                          status === "active"
                            ? t("consumers.activated")
                            : t("consumers.deactivated"),
                        )
                        .then(consumers.reload);
                    }}
                    onRestore={() => {
                      void action
                        .run(async () => {
                          await api.post(
                            tenantPath(tenantId, `/consumers/${encodeURIComponent(c.id)}/restore`),
                          );
                        }, t("consumers.restored"))
                        .then(consumers.reload);
                    }}
                  />
                  {c.deletedAt === null && can("consumers:delete") && (
                    <ConfirmButton
                      label={t("consumers.deleteRow", { name: c.name })}
                      onConfirm={() => {
                        void action
                          .run(async () => {
                            await api.delete(
                              tenantPath(tenantId, `/consumers/${encodeURIComponent(c.id)}`),
                            );
                          }, t("consumers.deleted"))
                          .then(consumers.reload);
                      }}
                    />
                  )}
                </span>
              ),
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
            <Field label={t("consumers.nameLabel")} name="name" maxLength={64} required />
            <Field label={t("consumers.descriptionLabel")} name="extra" maxLength={500} />
            <button className="gd-button" type="submit" disabled={action.busy}>
              {t("consumers.createButton")}
            </button>
          </form>
        )}
      </Section>
      <Section title={t("consumers.sources")} tour="consumers-sources">
        <DataTable
          caption={t("consumers.sources")}
          list={sources}
          rowKey={(s) => s.id}
          columns={[
            { header: t("consumers.col.name"), cell: (s) => s.name },
            { header: t("consumers.col.audience"), cell: (s) => <code>{s.audience}</code> },
            {
              header: t("consumers.col.status"),
              cell: (s) => <StateBadge status={s.status} deletedAt={s.deletedAt} />,
            },
            {
              header: t("identity.actions"),
              cell: (s) => (
                <span className="gd-row-actions">
                  <LifecycleActions
                    name={t("consumers.sourceName", { name: s.name })}
                    status={s.status}
                    deletedAt={s.deletedAt}
                    inactive="suspended"
                    canUpdate={can("sources:update")}
                    busy={action.busy}
                    onStatus={(status) => {
                      void action
                        .run(
                          async () => {
                            await api.patch(
                              tenantPath(tenantId, `/sources/${encodeURIComponent(s.id)}`),
                              { status },
                            );
                          },
                          status === "active"
                            ? t("consumers.sourceActivated")
                            : t("consumers.sourceDeactivated"),
                        )
                        .then(sources.reload);
                    }}
                    onRestore={() => {
                      void action
                        .run(async () => {
                          await api.post(
                            tenantPath(tenantId, `/sources/${encodeURIComponent(s.id)}/restore`),
                          );
                        }, t("consumers.sourceRestored"))
                        .then(sources.reload);
                    }}
                  />
                  {s.deletedAt === null && can("sources:delete") && (
                    <ConfirmButton
                      label={t("consumers.deleteSource", { name: s.name })}
                      onConfirm={() => {
                        void action
                          .run(async () => {
                            await api.delete(
                              tenantPath(tenantId, `/sources/${encodeURIComponent(s.id)}`),
                            );
                          }, t("consumers.sourceDeleted"))
                          .then(sources.reload);
                      }}
                    />
                  )}
                </span>
              ),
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
            <Field label={t("consumers.sourceNameLabel")} name="name" maxLength={64} required />
            <Field
              label={t("consumers.sourceAudienceLabel")}
              help={t("help.consumers.audience")}
              name="extra"
              maxLength={512}
              required
            />
            <button className="gd-button" type="submit" disabled={action.busy}>
              {t("consumers.createSource")}
            </button>
          </form>
        )}
      </Section>
    </>
  );
}
