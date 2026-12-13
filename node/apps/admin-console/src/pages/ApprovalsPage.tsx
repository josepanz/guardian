// Aprobaciones (maker-checker): solicitudes pendientes de un segundo aprobador. Quien pidió el cambio
// no puede aprobarlo (lo impone el backend; la consola solo muestra el rechazo).
import { useEffect, useState } from "react";
import { page } from "../api/parse";
import { makerPolicy, makerRequest, type MakerPolicy } from "../api/models";
import { tenantPath } from "../api/http";
import { ActionStatus, Check, DataTable, Section, when } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useSession } from "../state/session";

/**
 * Política de doble control del tenant: si está activo y para qué acciones. Las de master key son
 * siempre obligatorias y no se configuran. Cambiarla exige step-up y `maker-checker:configure`.
 */
function PolicySection() {
  const { api, can, tenantId, describe } = useSession();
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
    <Section title="Política de doble control">
      <ActionStatus action={save} />
      <p className="gd-hint">
        Origen: {policy.source === "tenant" ? "este tenant" : "variable de entorno"}. Siempre
        obligatorias (fuera de la política): {policy.mandatory.join(", ")}.
      </p>
      <Check
        label="Doble control activo"
        checked={enabled}
        disabled={!can("maker-checker:configure")}
        onChange={(e) => {
          setEnabled(e.target.checked);
        }}
      />
      <fieldset className="gd-fieldset" disabled={!can("maker-checker:configure")}>
        <legend>Acciones que exigen aprobación</legend>
        {policy.available.map((a) => (
          <Check
            key={a}
            label={a}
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
              void submit({ enabled, actions }, "Política guardada.");
            }}
          >
            Guardar política
          </button>
          <button
            type="button"
            className="gd-button gd-button--secondary"
            disabled={save.busy}
            onClick={() => {
              void submit({}, "Política restablecida a los valores por defecto.");
            }}
          >
            Usar valores por defecto
          </button>
        </span>
      )}
    </Section>
  );
}

export function ApprovalsPage() {
  const { api, can, tenantId } = useSession();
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
        verb === "approve" ? "Solicitud aprobada." : "Solicitud rechazada.",
      )
      .then(list.reload);
  };
  return (
    <>
      <PolicySection />
      <Section title="Solicitudes de aprobación">
        <ActionStatus action={action} />
        <DataTable
          caption="Solicitudes maker-checker"
          list={list}
          rowKey={(r) => r.id}
          columns={[
            { header: "Acción", cell: (r) => r.action },
            { header: "Estado", cell: (r) => r.status },
            { header: "Solicitó", cell: (r) => r.requestedBy },
            { header: "Decidió", cell: (r) => r.decidedBy ?? "—" },
            { header: "Vence", cell: (r) => when(r.expiresAt) },
            {
              header: "Acciones",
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
                      Aprobar {r.action}
                    </button>
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      disabled={action.busy}
                      onClick={() => {
                        decide(r.id, "reject");
                      }}
                    >
                      Rechazar {r.action}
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
