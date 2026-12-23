// Mantenimiento de plataforma: purga bajo demanda de filas vencidas. Dispara la MISMA tarea que el job
// periódico y el CronJob (idempotente y bajo advisory lock); muestra solo conteos, nunca filas. Exige
// step-up y queda en la auditoría.
import { useState } from "react";
import { purgeOutcome, type PurgeOutcome } from "../api/models";
import { ActionStatus, ConfirmButton, Section, TableScroll } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";

export function MaintenancePage() {
  const { api, can } = useSession();
  const action = useAction();
  const { t } = useI18n();
  const [outcome, setOutcome] = useState<PurgeOutcome | undefined>(undefined);
  return (
    <Section title={t("maintenance.title")}>
      <ActionStatus action={action} />
      <p>{t("maintenance.intro")}</p>
      {can("maintenance:purge") && (
        <ConfirmButton
          label={t("maintenance.purgeNow")}
          confirmLabel={t("maintenance.purge")}
          disabled={action.busy}
          onConfirm={() => {
            void action.run(async () => {
              const res = await api.post("/v1/admin/maintenance/purge", {});
              const out = purgeOutcome(res.body);
              if (out === undefined) throw new Error("RESPUESTA");
              setOutcome(out);
              return out.purged ? t("maintenance.done") : t("maintenance.busy");
            });
          }}
        />
      )}
      {outcome?.purged === true && (
        <TableScroll>
          <table className="gd-table">
            <caption>{t("maintenance.caption")}</caption>
            <thead>
              <tr>
                <th scope="col">{t("maintenance.col.table")}</th>
                <th scope="col">{t("maintenance.col.rows")}</th>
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
        </TableScroll>
      )}
    </Section>
  );
}
