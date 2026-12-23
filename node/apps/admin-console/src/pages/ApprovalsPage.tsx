// Aprobaciones (maker-checker): solicitudes pendientes de un segundo aprobador. Quien pidió el cambio
// no puede aprobarlo (lo impone el backend; la consola solo muestra el rechazo).
import { useEffect, useState } from "react";
import { page } from "../api/parse";
import { makerPolicy, makerRequest, type MakerPolicy } from "../api/models";
import { tenantPath } from "../api/http";
import { ActionStatus, Check, DataTable, Section } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";
import type { MessageKey } from "../i18n";

const ACTION_LABELS = {
  "tenant.create": "approvals.action.tenant.create",
  "role.assign": "approvals.action.role.assign",
  "permission.grant": "approvals.action.permission.grant",
  "notification-provider.create": "approvals.action.notification-provider.create",
  "notification-provider.update": "approvals.action.notification-provider.update",
  "master-key.rotate": "approvals.action.master-key.rotate",
  "master-key.retire": "approvals.action.master-key.retire",
} as const satisfies Record<string, MessageKey>;

/** Etiqueta legible de una acción de doble control; una desconocida se muestra con su código. */
function useActionLabel(): (code: string) => string {
  const { t } = useI18n();
  return (code) => {
    const keys: Readonly<Record<string, MessageKey>> = ACTION_LABELS;
    const key = Object.hasOwn(keys, code) ? keys[code] : undefined;
    return key === undefined ? code : t(key);
  };
}

/**
 * Política de doble control del tenant: si está activo y para qué acciones. Las de master key son
 * siempre obligatorias y no se configuran. Cambiarla exige step-up y `maker-checker:configure`.
 */
function PolicySection() {
  const { api, can, tenantId, describe } = useSession();
  const { t } = useI18n();
  const label = useActionLabel();
  const [policy, setPolicy] = useState<MakerPolicy | undefined>(undefined);
  const [loadError, setLoadError] = useState<string | undefined>(undefined);
  const [enabled, setEnabled] = useState(false);
  const [actions, setActions] = useState<readonly string[]>([]);
  const save = useAction();
  const path = tenantPath(tenantId, "/maker-checker/policy");

  const adopt = (p: MakerPolicy): void => {
    setPolicy(p);
    setEnabled(p.enabled);
    setActions(p.actions);
  };
  useEffect(() => {
    let cancelled = false;
    api
      .get(path, makerPolicy)
      .then((p) => {
        if (!cancelled) adopt(p);
      })
      .catch((e: unknown) => {
        if (!cancelled) setLoadError(describe(e));
      });
    return () => {
      cancelled = true;
    };
  }, [api, path, describe]);

  if (loadError !== undefined) return <p role="alert">{loadError}</p>;
  if (policy === undefined) return null;
  const submit = async (body: unknown, done: string): Promise<void> => {
    await save.run(async () => {
      const res = await api.put(path, body);
      const next = makerPolicy(res.body);
      if (next !== undefined) adopt(next);
    }, done);
  };
  return (
    <Section title={t("approvals.policyTitle")}>
      <ActionStatus action={save} />
      <p className="gd-hint">
        {t("approvals.source", {
          source:
            policy.source === "tenant" ? t("approvals.sourceTenant") : t("approvals.sourceEnv"),
          mandatory: policy.mandatory.map(label).join(", "),
        })}
      </p>
      <Check
        label={t("approvals.enabled")}
        checked={enabled}
        disabled={!can("maker-checker:configure")}
        onChange={(e) => {
          setEnabled(e.target.checked);
        }}
      />
      <fieldset className="gd-fieldset" disabled={!can("maker-checker:configure")}>
        <legend>{t("approvals.legend")}</legend>
        {policy.available.map((a) => (
          <Check
            key={a}
            label={label(a)}
            checked={actions.includes(a)}
            onChange={(e) => {
              setActions((cur) => (e.target.checked ? [...cur, a] : cur.filter((x) => x !== a)));
            }}
          />
        ))}
      </fieldset>
      {can("maker-checker:configure") && (
        <span className="gd-row-actions">
          <button
            type="button"
            className="gd-button"
            disabled={save.busy}
            onClick={() => {
              void submit({ enabled, actions }, t("approvals.saved"));
            }}
          >
            {t("approvals.savePolicy")}
          </button>
          <button
            type="button"
            className="gd-button gd-button--secondary"
            disabled={save.busy}
            onClick={() => {
              void submit({}, t("approvals.defaultsDone"));
            }}
          >
            {t("approvals.defaults")}
          </button>
        </span>
      )}
    </Section>
  );
}

export function ApprovalsPage() {
  const { api, can, tenantId } = useSession();
  const { t, when } = useI18n();
  const label = useActionLabel();
  const list = useList(
    (c) =>
      api.get(
        tenantPath(
          tenantId,
          `/maker-checker${c === undefined ? "" : `?cursor=${encodeURIComponent(c)}`}`,
        ),
        page(makerRequest),
      ),
    `mc:${tenantId}`,
  );
  const action = useAction();
  const decide = (id: string, verb: "approve" | "reject"): void => {
    void action
      .run(
        async () => {
          await api.post(
            tenantPath(tenantId, `/maker-checker/${encodeURIComponent(id)}/${verb}`),
            {},
          );
        },
        verb === "approve" ? t("approvals.approved") : t("approvals.rejected"),
      )
      .then(list.reload);
  };
  return (
    <>
      <PolicySection />
      <Section title={t("approvals.requestsTitle")}>
        <ActionStatus action={action} />
        <DataTable
          caption={t("approvals.caption")}
          list={list}
          rowKey={(r) => r.id}
          columns={[
            { header: t("approvals.col.action"), cell: (r) => label(r.action) },
            { header: t("approvals.col.state"), cell: (r) => r.status },
            { header: t("approvals.col.requestedBy"), cell: (r) => r.requestedBy },
            { header: t("approvals.col.decidedBy"), cell: (r) => r.decidedBy ?? "—" },
            { header: t("approvals.col.expires"), cell: (r) => when(r.expiresAt) },
            {
              header: t("approvals.col.actions"),
              cell: (r) =>
                r.status === "pending" && can("maker-checker:approve") ? (
                  <span className="gd-row-actions">
                    <button
                      className="gd-button"
                      type="button"
                      disabled={action.busy}
                      onClick={() => {
                        decide(r.id, "approve");
                      }}
                    >
                      {t("approvals.approve", { action: label(r.action) })}
                    </button>
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      disabled={action.busy}
                      onClick={() => {
                        decide(r.id, "reject");
                      }}
                    >
                      {t("approvals.reject", { action: label(r.action) })}
                    </button>
                  </span>
                ) : null,
            },
          ]}
        />
      </Section>
    </>
  );
}
