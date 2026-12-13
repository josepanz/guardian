// Aprobaciones (maker-checker): solicitudes pendientes de un segundo aprobador. Quien pidió el cambio
// no puede aprobarlo (lo impone el backend; la consola solo muestra el rechazo).
import { page } from "../api/parse";
import { makerRequest } from "../api/models";
import { tenantPath } from "../api/http";
import { ActionStatus, DataTable, Section, when } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useSession } from "../state/session";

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
  );
}
