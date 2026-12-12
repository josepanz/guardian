// Master keys: versión, estado y KCV (valor de control de 6 hex para verificar sin exponer la ROOT).
// Solo lectura: la consola nunca recibe ni muestra material de clave; la rotación es una ceremonia
// fuera de línea (ver docs/OPERATIONS.md).
import { useEffect, useState } from "react";
import { items, record } from "../api/parse";
import { masterKey, type MasterKey } from "../api/models";
import { Alert, DataTable, Section, when } from "../components/ui";
import { useSession } from "../state/session";

export function MasterKeysPage() {
  const { api, describe } = useSession();
  const [keys, setKeys] = useState<readonly MasterKey[] | undefined>(undefined);
  const [error, setError] = useState<string | undefined>(undefined);
  useEffect(() => {
    let cancelled = false;
    api
      .get("/v1/admin/master-keys", (v) => items(masterKey)({ items: record(v)?.items }))
      .then((k) => {
        if (!cancelled) setKeys(k);
      })
      .catch((e: unknown) => {
        if (!cancelled) setError(describe(e));
      });
    return () => {
      cancelled = true;
    };
  }, [api, describe]);
  return (
    <Section title="Versiones de master key">
      <p className="hint">Solo lectura. La consola no recibe ni muestra material de clave.</p>
      <Alert message={error} />
      <DataTable
        caption="Master keys"
        list={{
          items: keys ?? [],
          loading: keys === undefined && error === undefined,
          error: undefined,
          hasMore: false,
          more: () => undefined,
          reload: () => undefined,
        }}
        rowKey={(k) => String(k.version)}
        columns={[
          { header: "Versión", cell: (k) => k.version },
          { header: "Estado", cell: (k) => k.state },
          { header: "KCV", cell: (k) => <code>{k.kcv}</code> },
          { header: "Proveedor", cell: (k) => k.provider },
          { header: "Activada", cell: (k) => when(k.activatedAt) },
          { header: "Retirada", cell: (k) => when(k.retiredAt) },
        ]}
      />
    </Section>
  );
}
