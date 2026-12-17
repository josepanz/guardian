// Uso de las reglas de email en los flujos propios de guardian (oleada 16a), por tenant: auto-registro
// público y alta de usuarios por la API de administración. Cada flujo apunta a un ruleset del tenant y
// a un modo: apagado, sombra (solo registra lo que habría rechazado) o aplicar (rechaza). No hay flujo
// de invitaciones: guardian no tiene invitaciones por email. Sin estilos en línea (CSP).
import { useEffect, useState } from "react";
import {
  emailFlows,
  emailRuleset,
  type EmailFlows,
  type FlowMode,
} from "../api/email-rules-models";
import { query, tenantPath } from "../api/http";
import { page } from "../api/parse";
import { ActionStatus, Alert, Section, Select } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";

type FlowName = "register" | "adminCreate";
interface Draft {
  readonly ruleset: string;
  readonly mode: FlowMode;
}
const EMPTY: Draft = { ruleset: "", mode: "off" };
const MODES: readonly FlowMode[] = ["off", "shadow", "enforce"];

const draftOf = (flows: EmailFlows, name: FlowName): Draft => flows[name] ?? EMPTY;

export function EmailRuleFlows() {
  const { api, can, tenantId, describe } = useSession();
  const { t } = useI18n();
  const action = useAction();
  const write = can("email-rules:write");
  const [register, setRegister] = useState<Draft>(EMPTY);
  const [adminCreate, setAdminCreate] = useState<Draft>(EMPTY);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState<string | undefined>(undefined);
  const [version, setVersion] = useState(0);
  const rulesets = useList(
    (c) =>
      api.get(tenantPath(tenantId, `/email-rulesets${query({ cursor: c })}`), page(emailRuleset)),
    `email-flows-rulesets:${tenantId}`,
  );

  useEffect(() => {
    let cancelled = false;
    api
      .get(tenantPath(tenantId, "/email-rules-flows"), emailFlows)
      .then((f) => {
        if (cancelled) return;
        setRegister(draftOf(f, "register"));
        setAdminCreate(draftOf(f, "adminCreate"));
        setLoaded(true);
        setError(undefined);
      })
      .catch((e: unknown) => {
        if (!cancelled) setError(describe(e));
      });
    return () => {
      cancelled = true;
    };
  }, [api, tenantId, version, describe]);

  const codes = new Set(rulesets.items.map((r) => r.code));
  const options = (current: string): { value: string; label: string }[] => [
    { value: "", label: t("emailRules.flows.noRuleset") },
    ...[...codes, ...(current !== "" && !codes.has(current) ? [current] : [])].map((c) => ({
      value: c,
      label: c,
    })),
  ];
  const modeOptions = MODES.map((m) => ({ value: m, label: t(`emailRules.flows.mode.${m}`) }));

  const body = (): Record<string, unknown> => ({
    ...(register.ruleset === "" ? {} : { register }),
    ...(adminCreate.ruleset === "" ? {} : { adminCreate }),
  });

  const flow = (
    name: FlowName,
    draft: Draft,
    set: (d: Draft) => void,
    label: string,
    modeLabel: string,
  ) => (
    <div className="gd-filters">
      <Select
        label={label}
        name={`${name}Ruleset`}
        value={draft.ruleset}
        disabled={!write}
        onChange={(e) => {
          set({ ...draft, ruleset: e.target.value });
        }}
        options={options(draft.ruleset)}
      />
      <Select
        label={modeLabel}
        name={`${name}Mode`}
        value={draft.mode}
        disabled={!write}
        onChange={(e) => {
          const m = MODES.find((x) => x === e.target.value) ?? "off";
          set({ ...draft, mode: m });
        }}
        options={modeOptions}
      />
    </div>
  );

  return (
    <Section title={t("emailRules.flows.title")}>
      <ActionStatus action={action} />
      <Alert message={error} />
      <p className="gd-hint">{t("emailRules.flows.hint")}</p>
      {loaded &&
        flow(
          "register",
          register,
          setRegister,
          t("emailRules.flows.register.ruleset"),
          t("emailRules.flows.register.mode"),
        )}
      {loaded &&
        flow(
          "adminCreate",
          adminCreate,
          setAdminCreate,
          t("emailRules.flows.adminCreate.ruleset"),
          t("emailRules.flows.adminCreate.mode"),
        )}
      <p className="gd-hint">{t("emailRules.flows.noInvite")}</p>
      {write && loaded && (
        <button
          type="button"
          className="gd-button"
          disabled={action.busy}
          onClick={() => {
            void action
              .run(async () => {
                await api.put(tenantPath(tenantId, "/email-rules-flows"), body());
              }, t("emailRules.flows.saved"))
              .then((ok) => {
                if (ok) setVersion((n) => n + 1);
              });
          }}
        >
          {t("emailRules.flows.save")}
        </button>
      )}
    </Section>
  );
}
