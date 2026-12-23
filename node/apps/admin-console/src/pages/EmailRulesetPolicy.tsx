// Política de alias y dueños de un ruleset de email (oleada 16a). La política de alias decide si un
// email con `+etiqueta` se rechaza antes de evaluar las reglas (recomendado `deny` para altas). Los
// dueños limitan qué API Clients pueden evaluar el ruleset (vacío = cualquiera del tenant con el scope).
// El detalle lo monta con `key={version}`: tras guardar se recarga y el estado local se reinicia.
// Los nombres y clientIds que vienen del servidor se muestran siempre como texto.
import { useState } from "react";
import { apiClient } from "../api/models";
import type { AliasPolicy, EmailRuleset } from "../api/email-rules-models";
import { query, tenantPath } from "../api/http";
import { page } from "../api/parse";
import { ActionStatus, Check, Section, Select } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";

const MAX_OWNERS = 20;

export function EmailRulesetPolicy(props: {
  readonly root: string;
  readonly ruleset: EmailRuleset;
  readonly write: boolean;
  /** Avisa que se guardó algo; el detalle se recarga (y este panel se remonta), así que el aviso sube. */
  readonly onChanged: (notice: string) => void;
}) {
  const { api, tenantId } = useSession();
  const { t } = useI18n();
  const action = useAction();
  const { ruleset, root } = props;
  const [alias, setAlias] = useState<AliasPolicy>(ruleset.aliasPolicy);
  const [owners, setOwners] = useState<readonly string[]>(ruleset.ownerClients);

  const clients = useList(
    (c) => api.get(tenantPath(tenantId, `/api-clients${query({ cursor: c })}`), page(apiClient)),
    `email-owner-clients:${tenantId}`,
  );
  const known = new Map(clients.items.map((c) => [c.clientId, c.name] as const));
  // Dueños guardados que la lista no trae (otro permiso o página): se muestran igual, para no perderlos.
  const choices = [
    ...clients.items.map((c) => ({ clientId: c.clientId, label: `${c.name} (${c.clientId})` })),
    ...owners
      .filter((o) => !known.has(o))
      .map((o) => ({ clientId: o, label: t("emailRules.owners.unknown", { clientId: o }) })),
  ];
  const toggle = (clientId: string, on: boolean): void => {
    setOwners((cur) => (on ? [...cur, clientId] : cur.filter((o) => o !== clientId)));
  };

  const save = (body: Record<string, unknown>, done: string): void => {
    void action
      .run(async () => {
        await api.patch(root, body);
      }, done)
      .then((ok) => {
        if (ok) props.onChanged(done);
      });
  };

  return (
    <>
      {/* El aviso de éxito lo muestra el detalle (este panel se remonta al recargar); acá solo el error. */}
      <ActionStatus action={{ ...action, notice: undefined }} />
      <Section title={t("emailRules.alias.title")}>
        <Select
          label={t("emailRules.field.aliasPolicy")}
          help={t("help.emailRules.alias")}
          name="aliasPolicy"
          value={alias}
          disabled={!props.write}
          onChange={(e) => {
            setAlias(e.target.value === "deny" ? "deny" : "allow");
          }}
          options={[
            { value: "allow", label: t("emailRules.alias.allow") },
            { value: "deny", label: t("emailRules.alias.deny") },
          ]}
        />
        <p className="gd-hint">{t("emailRules.alias.hint")}</p>
        {props.write && (
          <button
            type="button"
            className="gd-button"
            disabled={action.busy || alias === ruleset.aliasPolicy}
            onClick={() => {
              save({ aliasPolicy: alias }, t("emailRules.alias.saved"));
            }}
          >
            {t("emailRules.alias.save")}
          </button>
        )}
      </Section>

      <Section title={t("emailRules.owners.title")}>
        <p className="gd-hint">{t("emailRules.owners.hint", { max: MAX_OWNERS })}</p>
        <fieldset>
          <legend>{t("emailRules.owners.legend")}</legend>
          {choices.length === 0 && <p>{t("emailRules.owners.noClients")}</p>}
          {choices.map((c) => (
            <Check
              key={c.clientId}
              label={c.label}
              checked={owners.includes(c.clientId)}
              disabled={
                !props.write || (!owners.includes(c.clientId) && owners.length >= MAX_OWNERS)
              }
              onChange={(e) => {
                toggle(c.clientId, e.target.checked);
              }}
            />
          ))}
        </fieldset>
        {owners.length === 0 && <p className="gd-hint">{t("emailRules.owners.none")}</p>}
        {props.write && (
          <button
            type="button"
            className="gd-button"
            disabled={
              action.busy ||
              (owners.length === ruleset.ownerClients.length &&
                owners.every((o) => ruleset.ownerClients.includes(o)))
            }
            onClick={() => {
              save({ ownerClients: [...owners] }, t("emailRules.owners.saved"));
            }}
          >
            {t("emailRules.owners.save")}
          </button>
        )}
      </Section>
    </>
  );
}
