// Sitios de captcha del tenant. La secreta del sitio se muestra UNA vez (alta y rotación); la
// sitekey es pública y se puede rotar con gracia. La secreta del proveedor del modo gateway no se
// devuelve nunca.
import { useState, type SyntheticEvent } from "react";
import { percent } from "./captcha-site-model";
import { page, record, str } from "../api/parse";
import { captchaSite, siteMode, siteProvider } from "../api/models";
import { query, tenantPath } from "../api/http";
import {
  ActionStatus,
  Alert,
  Badge,
  ConfirmButton,
  DataTable,
  Field,
  IncludeDeletedToggle,
  LifecycleActions,
  SecretOnce,
  Section,
  Select,
  StateBadge,
} from "../components/ui";
import { HostChips, splitHosts } from "../components/HostChips";
import type { MessageKey } from "../i18n";
import { WIDGET_MODES } from "./captcha-config-model";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";
import { Tour } from "../tour/Tour";

const STATUSES = ["active", "suspended", "revoked"] as const;
const SITE_PROVIDERS = ["local", "turnstile", "hcaptcha", "recaptcha"] as const;
const NO_FILTERS = { search: "", status: "", provider: "", mode: "", hostname: "" };

export function CaptchaPage(props: { readonly navigate?: (path: string) => void }) {
  const { api, can, tenantId, operatingTenant } = useSession();
  const { t, when, locale } = useI18n();
  const [withDeleted, setWithDeleted] = useState(false);
  const [graceHours, setGraceHours] = useState("");
  const [graceError, setGraceError] = useState<string | undefined>(undefined);
  // Borrador de los campos de texto y filtros aplicados (los desplegables aplican al elegir).
  const [draft, setDraft] = useState(NO_FILTERS);
  const [filters, setFilters] = useState(NO_FILTERS);
  const [hosts, setHosts] = useState<readonly string[]>([]);
  const [hostDraft, setHostDraft] = useState("");
  const list = useList(
    (c) =>
      api.get(
        tenantPath(
          tenantId,
          `/captcha-sites${query({ cursor: c, includeDeleted: withDeleted, ...filters })}`,
        ),
        page(captchaSite),
      ),
    `captcha:${tenantId}:${String(withDeleted)}:${JSON.stringify(filters)}`,
  );
  const filtered = Object.values(filters).some((v) => v !== "");
  const apply = (next: typeof NO_FILTERS): void => {
    setDraft(next);
    setFilters({ ...next, search: next.search.trim(), hostname: next.hostname.trim() });
  };
  const option = (value: string, label: string): { value: string; label: string } => ({
    value,
    label,
  });
  const all = option("", t("captcha.filter.all"));
  const statusText = (s: string): string =>
    (STATUSES as readonly string[]).includes(s) ? t(`common.status.${s}` as MessageKey) : s;
  const providerText = (p: string): string => (p === "local" ? t("captchaSite.provider.local") : p);
  const [secret, setSecret] = useState<{ title: string; value: string } | undefined>(undefined);
  const action = useAction();

  async function submitCreate(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const name = data.get("name");
    if (typeof name !== "string") return;
    // Lo escrito y todavía no agregado también se envía; el servidor valida cada hostname.
    const pending = splitHosts(hostDraft.toLowerCase());
    const allowedHosts = [...new Set([...hosts, ...pending])];
    const ok = await action.run(async () => {
      const res = await api.post(tenantPath(tenantId, "/captcha-sites"), {
        name: name.trim(),
        allowedHosts,
      });
      const value = str(record(res.body)?.secret);
      if (value !== undefined)
        setSecret({ title: t("captcha.secretTitle", { name: name.trim() }), value });
    }, t("captcha.created"));
    if (ok) {
      form.reset();
      setHosts([]);
      setHostDraft("");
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
        <form
          className="gd-toolbar"
          aria-label={t("captcha.filter.title")}
          onSubmit={(e) => {
            e.preventDefault();
            apply(draft);
          }}
          noValidate
        >
          <Field
            label={t("captcha.filter.search")}
            type="search"
            value={draft.search}
            maxLength={100}
            onChange={(e) => {
              setDraft({ ...draft, search: e.target.value });
            }}
          />
          <Field
            label={t("captcha.filter.hostname")}
            value={draft.hostname}
            maxLength={253}
            autoComplete="off"
            onChange={(e) => {
              setDraft({ ...draft, hostname: e.target.value });
            }}
          />
          <Select
            label={t("captcha.filter.status")}
            value={draft.status}
            options={[all, ...STATUSES.map((s) => option(s, statusText(s)))]}
            onChange={(e) => {
              apply({ ...draft, status: e.target.value });
            }}
          />
          <Select
            label={t("captcha.filter.provider")}
            value={draft.provider}
            options={[all, ...SITE_PROVIDERS.map((p) => option(p, providerText(p)))]}
            onChange={(e) => {
              apply({ ...draft, provider: e.target.value });
            }}
          />
          <Select
            label={t("captcha.filter.mode")}
            value={draft.mode}
            options={[all, ...WIDGET_MODES.map((m) => option(m, m))]}
            onChange={(e) => {
              apply({ ...draft, mode: e.target.value });
            }}
          />
          <button type="submit" className="gd-button gd-button--secondary">
            {t("captcha.filter.apply")}
          </button>
          {filtered && (
            <button
              type="button"
              className="gd-button gd-button--quiet"
              onClick={() => {
                apply(NO_FILTERS);
              }}
            >
              {t("captcha.filter.clear")}
            </button>
          )}
        </form>
        <DataTable
          caption={t("captcha.caption", { tenant: operatingTenant.name })}
          list={list}
          empty={filtered ? t("captcha.filter.empty") : t("captcha.empty")}
          rowKey={(s) => s.id}
          columns={[
            { header: t("captcha.col.name"), cell: (s) => s.name },
            {
              header: t("captcha.col.state"),
              cell: (s) => (
                <StateBadge
                  status={s.status}
                  deletedAt={s.deletedAt}
                  label={statusText(s.status)}
                />
              ),
            },
            {
              header: t("captcha.col.provider"),
              cell: (s) =>
                siteProvider(s) === "local" ? t("captcha.provider.localShort") : siteProvider(s),
            },
            { header: t("captcha.col.mode"), cell: (s) => <Badge>{siteMode(s)}</Badge> },
            { header: t("captcha.col.sitekey"), cell: (s) => <code>{s.siteKey}</code> },
            { header: t("captcha.col.hosts"), cell: (s) => s.allowedHosts.join(", ") },
            { header: t("captcha.col.grace"), cell: (s) => when(s.secretGraceUntil) },
            {
              header: t("captcha.col.verifiedRate"),
              tip: t("captcha.verifiedRate.tip"),
              numeric: true,
              cell: (s) => percent(s.verifiedRate ?? undefined, locale),
            },
            {
              header: t("captcha.col.config"),
              cell: (s) =>
                s.deletedAt === null && props.navigate !== undefined ? (
                  <a
                    aria-label={t("captcha.configure", { name: s.name })}
                    href={`/captcha/${encodeURIComponent(s.id)}/config`}
                    onClick={(e) => {
                      e.preventDefault();
                      props.navigate?.(`/captcha/${encodeURIComponent(s.id)}/config`);
                    }}
                  >
                    {t("captcha.short.configure")}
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
                          aria-label={t("captcha.rotateSecret", { name: s.name })}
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
                          {t("captcha.short.rotateSecret")}
                        </button>
                        <button
                          type="button"
                          className="gd-button gd-button--secondary"
                          disabled={action.busy}
                          aria-label={t("captcha.rotateSitekey", { name: s.name })}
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
                          {t("captcha.short.rotateSitekey")}
                        </button>
                      </>
                    )}
                    {s.deletedAt === null && can("captcha:delete") && (
                      <ConfirmButton
                        label={t("captcha.delete", { name: s.name })}
                        short={t("captcha.short.delete")}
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
            <HostChips
              label={t("captcha.fieldHosts")}
              help={t("help.captcha.hosts")}
              values={hosts}
              draft={hostDraft}
              onValues={setHosts}
              onDraft={setHostDraft}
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
