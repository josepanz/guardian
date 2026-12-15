// Master keys: versión, estado y KCV (valor de control de 6 hex para verificar sin exponer la ROOT).
// La consola nunca recibe ni muestra material de clave. Rotar crea una versión `pending` que un
// SEGUNDO administrador aprueba en "Aprobaciones" (maker-checker; contrastá el KCV); retirar una
// versión `verify_only` re-cifra lo cifrado con ella al aprobarse. Todo exige step-up (aviso global).
import { useCallback, useEffect, useState } from "react";
import { items, record } from "../api/parse";
import { masterKey, masterKeyCheck, type MasterKey, type MasterKeyCheck } from "../api/models";
import { ApiError } from "../api/http";
import { InfoTip } from "../components/InfoTip";
import { ActionStatus, Alert, ConfirmButton, DataTable, Section } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";
import { Tour } from "../tour/Tour";

const isVerifyOnly = (state: string): boolean => state === "verify_only" || state === "verify-only";

export function MasterKeysPage() {
  const { api, can, describe } = useSession();
  const [keys, setKeys] = useState<readonly MasterKey[] | undefined>(undefined);
  const [error, setError] = useState<string | undefined>(undefined);
  const [checks, setChecks] = useState<readonly MasterKeyCheck[] | undefined>(undefined);
  const action = useAction();
  const { t, when } = useI18n();

  const load = useCallback(() => {
    api
      .get("/v1/admin/master-keys", (v) => items(masterKey)({ items: record(v)?.items }))
      .then((k) => {
        setKeys(k);
        setError(undefined);
      })
      .catch((e: unknown) => {
        setError(describe(e));
      });
  }, [api, describe]);
  useEffect(load, [load]);

  const pendingNotice = (body: unknown): string => {
    const r = record(body);
    const kcv = typeof r?.kcv === "string" ? t("masterKeys.kcvNote", { kcv: r.kcv }) : "";
    return t("masterKeys.pending", { kcv });
  };

  return (
    <>
      <Section title={t("masterKeys.title")} tour="masterkeys-list">
        <Tour id="master-keys" />
        <p className="gd-hint">{t("masterKeys.hint")}</p>
        <Alert message={error} />
        <ActionStatus action={action} />
        <div
          className="gd-actions"
          {...(can("master-keys:rotate") ? { "data-tour": "masterkeys-rotate" } : {})}
        >
          {can("master-keys:rotate") && (
            <ConfirmButton
              label={t("masterKeys.rotate")}
              confirmLabel={t("masterKeys.rotateConfirm")}
              disabled={action.busy}
              onConfirm={() => {
                void action
                  .run(async () => pendingNotice((await api.post("/v1/admin/master-keys")).body))
                  .then(load);
              }}
            />
          )}
          {can("master-keys:rotate") && (
            <InfoTip label={t("masterKeys.rotate")} text={t("help.masterKeys.rotate")} />
          )}
          {can("master-keys:verify") && (
            <button
              type="button"
              className="gd-button gd-button--secondary"
              disabled={action.busy}
              onClick={() => {
                void action.run(async () => {
                  const res = await api.post("/v1/admin/master-keys/verify", {});
                  const parsed = items(masterKeyCheck)(res.body);
                  if (parsed === undefined) throw new ApiError(502);
                  setChecks(parsed);
                });
              }}
            >
              {t("masterKeys.verify")}
            </button>
          )}
        </div>
        <DataTable
          caption={t("masterKeys.caption")}
          list={{
            items: keys ?? [],
            loading: keys === undefined && error === undefined,
            error: undefined,
            hasMore: false,
            more: () => undefined,
            reload: load,
          }}
          rowKey={(k) => String(k.version)}
          columns={[
            { header: t("masterKeys.col.version"), cell: (k) => k.version },
            { header: t("masterKeys.col.state"), cell: (k) => k.state },
            { header: t("masterKeys.col.kcv"), cell: (k) => <code>{k.kcv}</code> },
            { header: t("masterKeys.col.provider"), cell: (k) => k.provider },
            { header: t("masterKeys.col.activated"), cell: (k) => when(k.activatedAt) },
            { header: t("masterKeys.col.retired"), cell: (k) => when(k.retiredAt) },
            {
              header: t("masterKeys.col.actions"),
              cell: (k) =>
                can("master-keys:retire") && isVerifyOnly(k.state) ? (
                  <ConfirmButton
                    label={t("masterKeys.retire", { version: String(k.version) })}
                    confirmLabel={t("masterKeys.retireConfirm")}
                    disabled={action.busy}
                    onConfirm={() => {
                      void action
                        .run(async () =>
                          pendingNotice(
                            (await api.post(`/v1/admin/master-keys/${String(k.version)}/retire`))
                              .body,
                          ),
                        )
                        .then(load);
                    }}
                  />
                ) : null,
            },
          ]}
        />
      </Section>
      {checks !== undefined && (
        <Section title={t("masterKeys.resultTitle")}>
          <DataTable
            caption={t("masterKeys.resultCaption")}
            list={{
              items: checks,
              loading: false,
              error: undefined,
              hasMore: false,
              more: () => undefined,
              reload: () => undefined,
            }}
            rowKey={(c) => String(c.version)}
            columns={[
              { header: t("masterKeys.col.version"), cell: (c) => c.version },
              { header: t("masterKeys.col.state"), cell: (c) => c.state },
              { header: t("masterKeys.col.kcv"), cell: (c) => <code>{c.kcv}</code> },
              {
                header: t("masterKeys.col.result"),
                cell: (c) => (c.ok ? t("masterKeys.ok") : t("masterKeys.failed")),
              },
            ]}
          />
        </Section>
      )}
    </>
  );
}
