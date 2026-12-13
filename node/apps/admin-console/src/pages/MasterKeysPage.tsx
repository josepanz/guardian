// Master keys: versión, estado y KCV (valor de control de 6 hex para verificar sin exponer la ROOT).
// La consola nunca recibe ni muestra material de clave. Rotar crea una versión `pending` que un
// SEGUNDO administrador aprueba en "Aprobaciones" (maker-checker; contrastá el KCV); retirar una
// versión `verify_only` re-cifra lo cifrado con ella al aprobarse. Todo exige step-up (aviso global).
import { useCallback, useEffect, useState } from "react";
import { items, record } from "../api/parse";
import { masterKey, masterKeyCheck, type MasterKey, type MasterKeyCheck } from "../api/models";
import { ApiError } from "../api/http";
import { ActionStatus, Alert, ConfirmButton, DataTable, Section, when } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useSession } from "../state/session";

const isVerifyOnly = (state: string): boolean => state === "verify_only" || state === "verify-only";

export function MasterKeysPage() {
  const { api, can, describe } = useSession();
  const [keys, setKeys] = useState<readonly MasterKey[] | undefined>(undefined);
  const [error, setError] = useState<string | undefined>(undefined);
  const [checks, setChecks] = useState<readonly MasterKeyCheck[] | undefined>(undefined);
  const action = useAction();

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
    const kcv = typeof r?.kcv === "string" ? ` KCV ${r.kcv}.` : "";
    return `Quedó pendiente de aprobación (maker-checker).${kcv} Un segundo administrador la aprueba en Aprobaciones.`;
  };

  return (
    <>
      <Section title="Versiones de master key">
        <p className="gd-hint">
          La consola no recibe ni muestra material de clave. Rotar y retirar exigen segundo factor
          reciente y la aprobación de otro administrador.
        </p>
        <Alert message={error} />
        <ActionStatus action={action} />
        <div className="gd-actions">
          {can("master-keys:rotate") && (
            <ConfirmButton
              label="Rotar master key"
              confirmLabel="Sí, rotar"
              disabled={action.busy}
              onConfirm={() => {
                void action
                  .run(async () => pendingNotice((await api.post("/v1/admin/master-keys")).body))
                  .then(load);
              }}
            />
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
              Verificar master keys
            </button>
          )}
        </div>
        <DataTable
          caption="Master keys"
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
            { header: "Versión", cell: (k) => k.version },
            { header: "Estado", cell: (k) => k.state },
            { header: "KCV", cell: (k) => <code>{k.kcv}</code> },
            { header: "Proveedor", cell: (k) => k.provider },
            { header: "Activada", cell: (k) => when(k.activatedAt) },
            { header: "Retirada", cell: (k) => when(k.retiredAt) },
            {
              header: "Acciones",
              cell: (k) =>
                can("master-keys:retire") && isVerifyOnly(k.state) ? (
                  <ConfirmButton
                    label={`Retirar versión ${String(k.version)}`}
                    confirmLabel="Sí, retirar"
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
        <Section title="Resultado de la verificación">
          <DataTable
            caption="Verificación de master keys"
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
              { header: "Versión", cell: (c) => c.version },
              { header: "Estado", cell: (c) => c.state },
              { header: "KCV", cell: (c) => <code>{c.kcv}</code> },
              { header: "Resultado", cell: (c) => (c.ok ? "correcta" : "FALLÓ") },
            ]}
          />
        </Section>
      )}
    </>
  );
}
