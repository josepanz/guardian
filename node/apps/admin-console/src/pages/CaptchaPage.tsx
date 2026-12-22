// Sitios de captcha del tenant. La secreta del sitio se muestra UNA vez (alta y rotación); la
// sitekey es pública y se puede rotar con gracia. La secreta del proveedor del modo gateway no se
// devuelve nunca.
import { useState, type SyntheticEvent } from "react";
import { percent } from "./captcha-site-model";
import { page, record, str } from "../api/parse";
import { captchaSite } from "../api/models";
import { query, tenantPath } from "../api/http";
import {
  ActionStatus,
  Alert,
  ConfirmButton,
  DataTable,
  Field,
  IncludeDeletedToggle,
  LifecycleActions,
  SecretOnce,
  Section,
  stateLabel,
} from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";
import { Tour } from "../tour/Tour";

export function CaptchaPage(props: { readonly navigate?: (path: string) => void }) {
  const { api, can, tenantId, operatingTenant } = useSession();
  const { t, when, locale } = useI18n();
  const [withDeleted, setWithDeleted] = useState(false);
  const [graceHours, setGraceHours] = useState("");
  const [graceError, setGraceError] = useState<string | undefined>(undefined);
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
      if (value !== undefined)
        setSecret({ title: t("captcha.secretTitle", { name: name.trim() }), value });
    }, t("captcha.created"));
    if (ok) {
      form.reset();
      list.reload();
    }
  }

  const base = (id: string): string =>
    tenantPath(tenantId, `/captcha-sites/${encodeURIComponent(id)}`);

  /** Cuerpo de una rotación: `graceHours` solo si se escribió (0 a 168); vacío = la gracia global. */
  function rotateBody(): { graceHours?: number } | undefined {
    const text = graceHours.trim();
    if (text === "") {
      setGraceError(undefined);
      return {};
    }
    const n = /^\d{1,3}$/.test(text) ? Number(text) : undefined;
    if (n === undefined || n > 168) {
      setGraceError(t("captcha.graceInvalid"));
      return undefined;
    }
    setGraceError(undefined);
    return { graceHours: n };
  }

  return (
    <>
      {secret !== undefined && (
        <SecretOnce
          title={secret.title}
          secrets={[{ label: t("captcha.secretLabel"), value: secret.value }]}
          onDismiss={() => {
            setSecret(undefined);
          }}
        />
      )}
      <ActionStatus action={action} />
      <Section title={t("captcha.sites")} tour="captcha-sites">
        <Tour id="captcha-list" />
        <IncludeDeletedToggle checked={withDeleted} onChange={setWithDeleted} />
        {can("captcha:update") && (
          <>
            <Field
              label={t("captcha.graceHours")}
              help={t("help.captcha.graceHours")}
              type="number"
              min={0}
              max={168}
              value={graceHours}
              onChange={(e) => {
                setGraceHours(e.target.value);
                setGraceError(undefined);
              }}
            />
            <Alert message={graceError} />
          </>
        )}
        <DataTable
          caption={t("captcha.caption", { tenant: operatingTenant.name })}
          list={list}
          rowKey={(s) => s.id}
          columns={[
            { header: t("captcha.col.name"), cell: (s) => s.name },
            { header: t("captcha.col.sitekey"), cell: (s) => <code>{s.siteKey}</code> },
            { header: t("captcha.col.hosts"), cell: (s) => s.allowedHosts.join(", ") },
            { header: t("captcha.col.state"), cell: (s) => stateLabel(t, s.status, s.deletedAt) },
            { header: t("captcha.col.grace"), cell: (s) => when(s.secretGraceUntil) },
            {
              header: t("captcha.col.verifiedRate"),
              tip: t("captcha.verifiedRate.tip"),
              cell: (s) => percent(s.verifiedRate ?? undefined, locale),
            },
            {
              header: t("captcha.col.config"),
              cell: (s) =>
                s.deletedAt === null && props.navigate !== undefined ? (
                  <a
                    href={`/captcha/${encodeURIComponent(s.id)}/config`}
                    onClick={(e) => {
                      e.preventDefault();
                      props.navigate?.(`/captcha/${encodeURIComponent(s.id)}/config`);
                    }}
                  >
                    {t("captcha.configure", { name: s.name })}
                  </a>
                ) : null,
            },
            {
              header: t("captcha.col.actions"),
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
                            status === "active" ? t("captcha.activated") : t("captcha.deactivated"),
                          )
                          .then(list.reload);
                      }}
                      onRestore={() => {
                        void action
                          .run(async () => {
                            await api.post(`${base(s.id)}/restore`, {});
                          }, t("captcha.restored"))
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
                            const body = rotateBody();
                            if (body === undefined) return;
                            void action
                              .run(async () => {
                                const res = await api.post(`${base(s.id)}/rotate-secret`, body);
                                const value = str(record(res.body)?.secret);
                                if (value !== undefined)
                                  setSecret({
                                    title: t("captcha.newSecretTitle", { name: s.name }),
                                    value,
                                  });
                              }, t("captcha.secretRotated"))
                              .then(list.reload);
                          }}
                        >
                          {t("captcha.rotateSecret", { name: s.name })}
                        </button>
                        <button
                          type="button"
                          className="gd-button gd-button--secondary"
                          disabled={action.busy}
                          onClick={() => {
                            const body = rotateBody();
                            if (body === undefined) return;
                            void action
                              .run(async () => {
                                await api.post(`${base(s.id)}/rotate-sitekey`, body);
                              }, t("captcha.sitekeyRotated"))
                              .then(list.reload);
                          }}
                        >
                          {t("captcha.rotateSitekey", { name: s.name })}
                        </button>
                      </>
                    )}
                    {s.deletedAt === null && can("captcha:delete") && (
                      <ConfirmButton
                        label={t("captcha.delete", { name: s.name })}
                        onConfirm={() => {
                          void action
                            .run(async () => {
                              await api.delete(base(s.id));
                            }, t("captcha.deleted"))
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
        <Section title={t("captcha.newSite")} tour="captcha-new">
          <form
            onSubmit={(e) => {
              void submitCreate(e);
            }}
            noValidate
          >
            <Field label={t("captcha.fieldName")} name="name" maxLength={100} required />
            <Field
              label={t("captcha.fieldHosts")}
              name="hosts"
              help={t("help.captcha.hosts")}
              required
            />
            <button className="gd-button" type="submit" disabled={action.busy}>
              {t("captcha.createSite")}
            </button>
          </form>
        </Section>
      )}
    </>
  );
}
