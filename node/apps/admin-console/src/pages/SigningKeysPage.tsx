// Claves de firma de tokens (JWKS de la plataforma). Rotar PRE-PUBLICA la clave siguiente en la JWKS (los
// verificadores con la JWKS en caché ya la conocen) y se activa pasado el margen de pre-publicación;
// retirar cancela una pendiente o corta ya la publicación de una retirada (clave comprometida). La
// activa no se retira: primero se rota. Nunca se muestra material privado. Exige step-up.
import { items } from "../api/parse";
import { signingKey } from "../api/models";
import { ActionStatus, ConfirmButton, Section, TableScroll } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";

export function SigningKeysPage() {
  const { api, can } = useSession();
  const { t, when } = useI18n();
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
    <Section title={t("signingKeys.title")}>
      <ActionStatus action={action} />
      {list.error !== undefined && <p role="alert">{list.error}</p>}
      <TableScroll>
        <table className="gd-table">
          <caption>{t("signingKeys.caption")}</caption>
          <thead>
            <tr>
              <th scope="col">kid</th>
              <th scope="col">{t("signingKeys.col.alg")}</th>
              <th scope="col">{t("signingKeys.col.state")}</th>
              <th scope="col">{t("signingKeys.col.activation")}</th>
              <th scope="col">{t("signingKeys.col.published")}</th>
              <th scope="col">{t("signingKeys.col.publishedUntil")}</th>
              <th scope="col">{t("signingKeys.col.actions")}</th>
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
                  {k.state === "pending"
                    ? t("signingKeys.state.pending")
                    : k.state === "active"
                      ? t("signingKeys.state.active")
                      : t("signingKeys.state.retired")}
                </td>
                <td>{when(k.activatedAt)}</td>
                <td>{k.published ? t("signingKeys.yes") : t("signingKeys.no")}</td>
                <td>{when(k.verifyUntil)}</td>
                <td>
                  {can("signing-keys:retire") && k.state !== "active" && k.published && (
                    <ConfirmButton
                      label={t("signingKeys.retire", { kid: k.kid })}
                      onConfirm={() => {
                        void action
                          .run(async () => {
                            await api.post(
                              `/v1/admin/signing-keys/${encodeURIComponent(k.kid)}/retire`,
                              {},
                            );
                          }, t("signingKeys.retired"))
                          .then(reload);
                      }}
                    />
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </TableScroll>
      {list.loading && <p>{t("common.loading")}</p>}
      {can("signing-keys:rotate") && (
        <ConfirmButton
          label={t("signingKeys.rotatePq")}
          confirmLabel={t("signingKeys.rotatePqConfirm")}
          disabled={action.busy}
          onConfirm={() => {
            void action
              .run(async () => {
                await api.post("/v1/admin/signing-keys/rotate", { family: "pq" });
              }, t("signingKeys.rotatedPq"))
              .then(reload);
          }}
        />
      )}
      {can("signing-keys:rotate") && (
        <ConfirmButton
          label={t("signingKeys.rotate")}
          confirmLabel={t("signingKeys.rotateConfirm")}
          disabled={action.busy}
          onConfirm={() => {
            void action
              .run(async () => {
                await api.post("/v1/admin/signing-keys/rotate", {});
              }, t("signingKeys.rotated"))
              .then(reload);
          }}
        />
      )}
    </Section>
  );
}
