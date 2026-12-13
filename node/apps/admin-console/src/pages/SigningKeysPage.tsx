// Claves de firma de tokens (JWKS de la plataforma). Rotar PRE-PUBLICA la clave siguiente en la JWKS (los
// verificadores con la JWKS en caché ya la conocen) y se activa pasado el margen de pre-publicación;
// retirar cancela una pendiente o corta ya la publicación de una retirada (clave comprometida). La
// activa no se retira: primero se rota. Nunca se muestra material privado. Exige step-up.
import { items } from "../api/parse";
import { signingKey } from "../api/models";
import { ActionStatus, ConfirmButton, Section, when } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useSession } from "../state/session";

export function SigningKeysPage() {
  const { api, can } = useSession();
  const list = useList(
    async (cursor) => ({
      items: cursor === undefined ? await api.get("/v1/admin/signing-keys", items(signingKey)) : [],
      nextCursor: null,
    }),
    "signing-keys",
  );
  const action = useAction();
  const reload = (): void => {
    list.reload();
  };
  return (
    <Section title="Claves de firma">
      <ActionStatus action={action} />
      {list.error !== undefined && <p role="alert">{list.error}</p>}
      <table className="gd-table">
        <caption>Claves de firma de tokens</caption>
        <thead>
          <tr>
            <th scope="col">kid</th>
            <th scope="col">Algoritmo</th>
            <th scope="col">Estado</th>
            <th scope="col">Activación</th>
            <th scope="col">Publicada</th>
            <th scope="col">Se publica hasta</th>
            <th scope="col">Acciones</th>
          </tr>
        </thead>
        <tbody>
          {list.items.map((k) => (
            <tr key={k.kid}>
              <td>
                <code>{k.kid}</code>
              </td>
              <td>{k.alg}</td>
              <td>
                {k.state === "pending" ? "pendiente" : k.state === "active" ? "activa" : "retirada"}
              </td>
              <td>{when(k.activatedAt)}</td>
              <td>{k.published ? "sí" : "no"}</td>
              <td>{when(k.verifyUntil)}</td>
              <td>
                {can("signing-keys:retire") && k.state !== "active" && k.published && (
                  <ConfirmButton
                    label={`Retirar clave ${k.kid}`}
                    onConfirm={() => {
                      void action
                        .run(async () => {
                          await api.post(
                            `/v1/admin/signing-keys/${encodeURIComponent(k.kid)}/retire`,
                            {},
                          );
                        }, "Clave retirada: ya no se publica en la JWKS.")
                        .then(reload);
                    }}
                  />
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {list.loading && <p>Cargando…</p>}
      {can("signing-keys:rotate") && (
        <ConfirmButton
          label="Rotar clave post-cuántica (ML-DSA-65)"
          confirmLabel="Rotar clave PQ ahora"
          disabled={action.busy}
          onConfirm={() => {
            void action
              .run(async () => {
                await api.post("/v1/admin/signing-keys/rotate", { family: "pq" });
              }, "Clave PQ siguiente pre-publicada: se activa al cumplirse el margen de la JWKS.")
              .then(reload);
          }}
        />
      )}
      {can("signing-keys:rotate") && (
        <ConfirmButton
          label="Rotar clave de firma"
          confirmLabel="Rotar ahora"
          disabled={action.busy}
          onConfirm={() => {
            void action
              .run(async () => {
                await api.post("/v1/admin/signing-keys/rotate", {});
              }, "Clave siguiente pre-publicada: se activa al cumplirse el margen de la JWKS.")
              .then(reload);
          }}
        />
      )}
    </Section>
  );
}
