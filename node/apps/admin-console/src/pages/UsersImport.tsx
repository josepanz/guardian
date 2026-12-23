// Importación masiva de usuarios (oleada 20a): se sube un JSON (`[...]` o `{ "users": [...] }`), con
// opción "simulación" que valida sin escribir, y se muestra el resultado (creados, omitidos y filas
// rechazadas con su motivo). Los hashes viajan tal cual en el cuerpo y nunca se muestran ni se guardan
// en la consola; el servidor pide MFA reciente (step-up) y acota el lote a 1000 filas.
import { useState, type SyntheticEvent } from "react";
import { arrayOf, isRecord, num, obj, str, strings, withDefault } from "../api/parse";
import { csvToUserRows } from "../attributes/csv-import";
import { useAttributeDefs } from "../hooks/useAttributeDefs";
import { tenantPath } from "../api/http";
import type { Parser } from "../api/parse";
import { ActionStatus, Alert, Check, Field, Section } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useI18n } from "../i18n/I18nProvider";
import type { MessageKey, Translate } from "../i18n";
import { useSession } from "../state/session";

export const IMPORT_MAX_ROWS = 1000;
const REASONS = [
  "email_required",
  "email_invalid",
  "phone_invalid",
  "password_hash_unsupported",
  "email_not_allowed",
  "role_not_found",
  "role_privileged",
  "role_not_allowed",
  "attributes_invalid",
] as const;

interface Rejected {
  readonly index: number;
  readonly reason: string;
  readonly fields: readonly string[];
}
interface ImportOutcome {
  readonly created: number;
  readonly skipped: number;
  readonly rejected: readonly Rejected[];
  readonly dryRun: boolean;
}

const rejectedItem: Parser<Rejected> = obj<Rejected>({
  index: num,
  reason: str,
  fields: withDefault(strings, []),
});
const outcome: Parser<ImportOutcome> = (v) => {
  if (!isRecord(v)) return undefined;
  const rows = arrayOf(rejectedItem)(v.rejected);
  const created = num(v.created);
  const skipped = num(v.skipped);
  if (rows === undefined || created === undefined || skipped === undefined) return undefined;
  return { created, skipped, rejected: rows, dryRun: v.dryRun === true };
};

/** `[...]` o `{ users: [...] }` → filas; `undefined` si no es una lista de objetos. */
function rowsOf(json: unknown): readonly unknown[] | undefined {
  const list = Array.isArray(json) ? (json as unknown[]) : isRecord(json) ? json.users : undefined;
  return Array.isArray(list) && list.every(isRecord) ? list : undefined;
}

export function UsersImport() {
  const { api, can, tenantId } = useSession();
  const { t } = useI18n();
  const action = useAction();
  const attrDefs = useAttributeDefs("user");
  const [result, setResult] = useState<ImportOutcome | undefined>(undefined);
  const [problem, setProblem] = useState<string | undefined>(undefined);
  if (!can("users:import")) return null;

  async function submit(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    const input = form.elements.namedItem("file");
    const file = input instanceof HTMLInputElement ? input.files?.[0] : undefined;
    const dryRun = new FormData(form).get("dryRun") === "on";
    setResult(undefined);
    setProblem(undefined);
    action.reset();
    if (file === undefined) {
      setProblem(t("users.import.noFile"));
      return;
    }
    let users: readonly unknown[] | undefined;
    if (/\.csv$/i.test(file.name) || file.type === "text/csv") {
      const csv = csvToUserRows(await file.text(), attrDefs);
      if ("error" in csv) {
        setProblem(t("users.import.csvError", { reason: csv.error, line: csv.line ?? 0 }));
        return;
      }
      users = csv.rows;
    } else {
      let json: unknown;
      try {
        json = JSON.parse(await file.text());
      } catch {
        setProblem(t("users.import.invalidFile"));
        return;
      }
      users = rowsOf(json);
    }
    if (users === undefined) {
      setProblem(t("users.import.invalidFile"));
      return;
    }
    if (users.length === 0 || users.length > IMPORT_MAX_ROWS) {
      setProblem(t("users.import.tooMany", { max: IMPORT_MAX_ROWS }));
      return;
    }
    await action.run(async () => {
      const res = await api.post(tenantPath(tenantId, "/users/import"), { users, dryRun });
      const parsed = outcome(res.body);
      if (parsed === undefined) throw new Error("bad-response");
      setResult(parsed);
      return parsed.dryRun ? t("users.import.doneDry") : t("users.import.done");
    });
  }

  return (
    <Section title={t("users.import.title")}>
      <p className="gd-hint">{t("users.import.hint", { max: IMPORT_MAX_ROWS })}</p>
      <p className="gd-hint">{t("users.import.csvHint")}</p>
      <form
        onSubmit={(e) => {
          void submit(e);
        }}
        noValidate
      >
        <Field
          label={t("users.import.file")}
          name="file"
          type="file"
          accept="application/json,.json,text/csv,.csv"
        />
        <Check label={t("users.import.dryRun")} name="dryRun" defaultChecked />
        <Alert message={problem} />
        <ActionStatus action={action} />
        <button className="gd-button" type="submit" disabled={action.busy}>
          {t("users.import.button")}
        </button>
      </form>
      {result !== undefined && (
        <div role="region" aria-label={t("users.import.resultLabel")}>
          <p>
            {t("users.import.result", {
              created: result.created,
              skipped: result.skipped,
              rejected: result.rejected.length,
            })}
          </p>
          {result.rejected.length > 0 && (
            <ul>
              {result.rejected.map((r) => (
                <li key={r.index}>
                  {t("users.import.rejectedItem", {
                    row: r.index + 1,
                    reason: reasonText(t, r.reason, r.fields),
                  })}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </Section>
  );
}

function reasonText(t: Translate, reason: string, fields: readonly string[]): string {
  return (REASONS as readonly string[]).includes(reason)
    ? t(`users.import.reason.${reason}` as MessageKey, { fields: fields.join(", ") })
    : t("users.import.reason.unknown");
}
