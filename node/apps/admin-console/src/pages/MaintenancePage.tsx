// Mantenimiento de plataforma: purga bajo demanda de filas vencidas. Dispara la MISMA tarea que el job
// periódico y el CronJob (idempotente y bajo advisory lock); muestra solo conteos, nunca filas. Exige
// step-up y queda en la auditoría.
import { useState } from "react";
import { purgeOutcome, type PurgeOutcome } from "../api/models";
import { ActionStatus, ConfirmButton, Section } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useSession } from "../state/session";

export function MaintenancePage() {
  const { api, can } = useSession();
  const action = useAction();
  const [outcome, setOutcome] = useState<PurgeOutcome | undefined>(undefined);
  return (
    <Section title="Purga de filas vencidas">
      <ActionStatus action={action} />
      <p>
        Borra lo que ya no sirve (sesiones, códigos, tokens vencidos, métricas viejas, auditoría de
        datos fuera de la retención). Es la misma tarea que corre sola; es seguro repetirla.
      </p>
      {can("maintenance:purge") && (
        <ConfirmButton
          label="Purgar ahora"
          confirmLabel="Purgar"
          disabled={action.busy}
          onConfirm={() => {
            void action.run(async () => {
              const res = await api.post("/v1/admin/maintenance/purge", {});
              const out = purgeOutcome(res.body);
              if (out === undefined) throw new Error("RESPUESTA");
              setOutcome(out);
              return out.purged
                ? "Purga ejecutada."
                : "Otro proceso ya está purgando; no se hizo nada.";
            });
          }}
        />
      )}
      {outcome?.purged === true && (
        <table className="gd-table">
          <caption>Filas borradas por tabla</caption>
          <thead>
            <tr>
              <th scope="col">Tabla</th>
              <th scope="col">Filas</th>
            </tr>
          </thead>
          <tbody>
            {Object.entries(outcome.counts).map(([table, n]) => (
              <tr key={table}>
                <td>{table}</td>
                <td>{n}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Section>
  );
}
