// Proveedores de notificación (cadena de failover por canal y estado del circuito, sin credenciales)
// y ledger de envíos del tenant con el destinatario enmascarado.
import { useEffect, useState } from "react";
import { items, page, record, type Page } from "../api/parse";
import {
  ledgerEntry,
  providerChannel,
  type LedgerEntry,
  type ProviderChannel,
} from "../api/models";
import { tenantPath } from "../api/http";
import { Alert, DataTable, Section, when } from "../components/ui";
import { useList } from "../hooks/useList";
import { useSession } from "../state/session";

export function ProvidersPage() {
  const { api, can, tenantId, describe } = useSession();
  const [channels, setChannels] = useState<readonly ProviderChannel[] | undefined>(undefined);
  const [error, setError] = useState<string | undefined>(undefined);
  useEffect(() => {
    let cancelled = false;
    api
      .get("/v1/admin/notification-providers", (v) =>
        items(providerChannel)({ items: record(v)?.channels }),
      )
      .then((c) => {
        if (!cancelled) setChannels(c);
      })
      .catch((e: unknown) => {
        if (!cancelled) setError(describe(e));
      });
    return () => {
      cancelled = true;
    };
  }, [api, describe]);
  const ledger = useList(
    (): Promise<Page<LedgerEntry>> =>
      api.get(tenantPath(tenantId, "/notifications"), page(ledgerEntry)),
    `ledger:${tenantId}`,
  );
  return (
    <>
      <Section title="Proveedores configurados">
        <Alert message={error} />
        {channels?.map((c) => (
          <div key={c.channel}>
            <h3>Canal {c.channel}</h3>
            {c.providers.length === 0 ? (
              <p className="hint">Sin proveedores configurados.</p>
            ) : (
              <ol aria-label={`Cadena de ${c.channel}`}>
                {c.providers.map((p) => (
                  <li key={p.name}>
                    {p.name} — circuito {p.state}
                  </li>
                ))}
              </ol>
            )}
          </div>
        ))}
      </Section>
      {can("notifications:read") && (
        <Section title="Envíos recientes">
          <DataTable
            caption="Ledger de notificaciones"
            list={ledger}
            rowKey={(e) => e.id}
            columns={[
              { header: "Fecha", cell: (e) => when(e.at) },
              { header: "Canal", cell: (e) => e.channel },
              { header: "Proveedor", cell: (e) => e.provider },
              { header: "Destinatario", cell: (e) => e.recipient },
              { header: "Plantilla", cell: (e) => e.template },
              { header: "Estado", cell: (e) => e.status },
            ]}
          />
        </Section>
      )}
    </>
  );
}
