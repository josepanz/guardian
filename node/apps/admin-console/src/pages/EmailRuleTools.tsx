// Herramientas de un ruleset de email (oleada 15a): probar un email (decisión, motivo, regla y traza,
// incluso con la regla del formulario como borrador) e importar reglas desde CSV o desde otro ruleset
// con vista previa (dry run). La importación es todo o nada: con errores no se puede aplicar.
import { useState, type ChangeEvent } from "react";
import {
  emailTestResult,
  importResult,
  type EmailTestResult,
  type ImportResult,
} from "../api/email-rules-models";
import {
  Alert,
  ActionStatus,
  Area,
  Check,
  DataTable,
  Field,
  Section,
  Select,
  TableScroll,
} from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useI18n } from "../i18n/I18nProvider";
import type { MessageKey } from "../i18n";
import { useSession } from "../state/session";
import { Tour } from "../tour/Tour";
import { draftBody, type RuleDraft } from "./email-rule-draft";
import { problemLabel } from "./email-rule-problems";

const REASONS = ["rule", "default", "malformed", "ruleset-suspended", "alias-not-allowed"] as const;
const MATCHED_BY = ["alias-policy", "rule", "default", "malformed", "ruleset-suspended"] as const;
const TRACE = [
  "matched",
  "no_match",
  "invalid_pattern",
  "inactive",
  "not_yet_valid",
  "expired",
  "not_reached",
] as const;

export function EmailRuleTest(props: {
  readonly root: string;
  readonly draft: RuleDraft | undefined;
}) {
  const { api } = useSession();
  const { t } = useI18n();
  const action = useAction();
  const [email, setEmail] = useState("");
  const [useDraft, setUseDraft] = useState(false);
  const [result, setResult] = useState<EmailTestResult | undefined>(undefined);

  async function run(): Promise<void> {
    await action.run(async () => {
      const res = await api.post(`${props.root}/test`, {
        email,
        ...(useDraft && props.draft !== undefined ? { draftRule: draftBody(props.draft) } : {}),
      });
      setResult(emailTestResult(res.body));
    });
  }

  return (
    <Section title={t("emailRules.test.title")} tour="emailrules-test">
      <ActionStatus action={action} />
      <Field
        label={t("emailRules.test.email")}
        name="testEmail"
        type="text"
        maxLength={512}
        value={email}
        onChange={(e) => {
          setEmail(e.target.value);
        }}
      />
      {props.draft !== undefined && (
        <Check
          label={t("emailRules.test.draft")}
          checked={useDraft}
          onChange={(e) => {
            setUseDraft(e.target.checked);
          }}
        />
      )}
      <button
        type="button"
        className="gd-button"
        disabled={action.busy || email.trim() === ""}
        onClick={() => {
          void run();
        }}
      >
        {t("emailRules.test.run")}
      </button>
      {result !== undefined && (
        <div aria-live="polite" data-testid="test-result">
          {result.suspended && (
            <p className="gd-alert-inline">{t("emailRules.test.suspendedWarn")}</p>
          )}
          <dl className="gd-profile">
            <dt>{t("emailRules.test.decision")}</dt>
            <dd>
              {t(
                result.decision === "allow"
                  ? "emailRules.test.decision.allow"
                  : "emailRules.test.decision.deny",
              )}
            </dd>
            <dt>{t("emailRules.test.reason")}</dt>
            <dd>
              {t(`emailRules.test.reason.${REASONS.find((r) => r === result.reason) ?? "rule"}`)}
            </dd>
            {result.matchedBy !== null && (
              <>
                <dt>{t("emailRules.test.matchedBy")}</dt>
                <dd>
                  {t(
                    `emailRules.test.matchedBy.${MATCHED_BY.find((m) => m === result.matchedBy) ?? "rule"}`,
                  )}
                </dd>
              </>
            )}
            {result.ruleId !== null && (
              <>
                <dt>{t("emailRules.test.rule")}</dt>
                <dd>
                  {result.ruleId === "draft" ? (
                    t("emailRules.test.draftRule")
                  ) : (
                    <code>{result.ruleId}</code>
                  )}
                </dd>
              </>
            )}
            {result.normalizedEmail !== null && (
              <>
                <dt>{t("emailRules.test.normalized")}</dt>
                <dd>
                  <code>{result.normalizedEmail}</code>
                </dd>
              </>
            )}
            {result.canonicalEmail !== null && (
              <>
                <dt>{t("emailRules.test.canonical")}</dt>
                <dd>
                  <code>{result.canonicalEmail}</code>
                </dd>
              </>
            )}
            <dt>{t("emailRules.test.version")}</dt>
            <dd>{String(result.version)}</dd>
          </dl>
          {result.trace.length > 0 && (
            <TableScroll>
              <table className="gd-table">
                <caption>{t("emailRules.test.trace")}</caption>
                <thead>
                  <tr>
                    <th scope="col">{t("emailRules.trace.rule")}</th>
                    <th scope="col">{t("emailRules.col.priority")}</th>
                    <th scope="col">{t("emailRules.col.effect")}</th>
                    <th scope="col">{t("emailRules.trace.result")}</th>
                    {result.trace.some((r) => r.reason !== null) && (
                      <th scope="col">{t("emailRules.trace.reason")}</th>
                    )}
                  </tr>
                </thead>
                <tbody>
                  {result.trace.map((row) => (
                    <tr key={row.ruleId}>
                      <td>
                        {row.ruleId === "draft" ? (
                          t("emailRules.test.draftRule")
                        ) : (
                          <code>{row.ruleId}</code>
                        )}
                      </td>
                      <td>{String(row.priority)}</td>
                      <td>
                        {t(
                          row.effect === "deny"
                            ? "emailRules.effect.deny"
                            : "emailRules.effect.allow",
                        )}
                      </td>
                      <td>
                        {t(
                          `emailRules.trace.${TRACE.find((s) => s === row.status) ?? "no_match"}` as MessageKey,
                        )}
                      </td>
                      {result.trace.some((r) => r.reason !== null) && <td>{row.reason ?? ""}</td>}
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableScroll>
          )}
        </div>
      )}
    </Section>
  );
}

export function EmailRuleImport(props: {
  readonly root: string;
  readonly code: string;
  readonly onApplied: () => void;
}) {
  const { api } = useSession();
  const { t } = useI18n();
  const action = useAction();
  const [source, setSource] = useState<"csv" | "ruleset">("csv");
  const [csv, setCsv] = useState("");
  const [from, setFrom] = useState("");
  const [preview, setPreview] = useState<ImportResult | undefined>(undefined);
  const [fileError, setFileError] = useState<string | undefined>(undefined);

  const body = (dryRun: boolean): Record<string, unknown> => ({
    ...(source === "csv" ? { csv } : { fromRuleset: from.trim() }),
    dryRun,
  });
  const reset = (): void => {
    setPreview(undefined);
  };

  function load(event: ChangeEvent<HTMLInputElement>): void {
    const file = event.target.files?.[0];
    if (file === undefined) return;
    setFileError(undefined);
    file
      .text()
      .then((content) => {
        setCsv(content);
        reset();
      })
      .catch(() => {
        setFileError(t("err.generic"));
      });
  }

  const ready = source === "csv" ? csv.trim() !== "" : from.trim() !== "";
  const blocked = preview !== undefined && preview.errorCount > 0;

  return (
    <Section title={t("emailRules.import.title")} tour="emailrules-import">
      <Tour id="email-rules-import" />
      <ActionStatus action={action} />
      <Alert message={fileError} />
      <Select
        label={t("emailRules.import.source")}
        name="importSource"
        value={source}
        onChange={(e) => {
          setSource(e.target.value === "ruleset" ? "ruleset" : "csv");
          reset();
        }}
        options={[
          { value: "csv", label: t("emailRules.import.source.csv") },
          { value: "ruleset", label: t("emailRules.import.source.ruleset") },
        ]}
      />
      {source === "csv" ? (
        <>
          <Field
            label={t("emailRules.import.file")}
            name="importFile"
            type="file"
            accept=".csv,text/csv"
            onChange={load}
          />
          <Area
            label={t("emailRules.import.csv")}
            name="importCsv"
            hint={t("emailRules.import.csvHint")}
            help={t("help.emailRules.csv")}
            rows={6}
            value={csv}
            onChange={(e) => {
              setCsv(e.target.value);
              reset();
            }}
          />
        </>
      ) : (
        <Field
          label={t("emailRules.import.from")}
          name="importFrom"
          maxLength={64}
          value={from}
          onChange={(e) => {
            setFrom(e.target.value);
            reset();
          }}
        />
      )}
      <span className="gd-row-actions">
        <button
          type="button"
          className="gd-button gd-button--secondary"
          disabled={action.busy || !ready}
          onClick={() => {
            void action.run(async () => {
              const res = await api.post(`${props.root}/rules/import`, body(true));
              setPreview(importResult(res.body));
            });
          }}
        >
          {t("emailRules.import.preview")}
        </button>
        <button
          type="button"
          className="gd-button"
          disabled={
            action.busy || !ready || preview === undefined || blocked || preview.toCreate === 0
          }
          onClick={() => {
            void action
              .run(async () => {
                const res = await api.post(`${props.root}/rules/import`, body(false));
                const done = importResult(res.body);
                setPreview(undefined);
                props.onApplied();
                return t("emailRules.import.applied", { count: done?.toCreate ?? 0 });
              })
              .then(() => undefined);
          }}
        >
          {t("emailRules.import.apply")}
        </button>
      </span>
      {preview !== undefined && (
        <div aria-live="polite" data-testid="import-preview">
          <p>
            {t("emailRules.import.summary", {
              total: preview.total,
              create: preview.toCreate,
              dup: preview.duplicates,
              errors: preview.errorCount,
            })}
          </p>
          {blocked && <p className="gd-alert-inline">{t("emailRules.import.blocked")}</p>}
          <DataTable
            caption={t("emailRules.import.title")}
            list={{
              items: preview.preview,
              loading: false,
              error: undefined,
              hasMore: false,
              more: () => undefined,
              reload: () => undefined,
            }}
            rowKey={(r) => String(r.line)}
            columns={[
              { header: t("emailRules.import.line"), cell: (r) => String(r.line) },
              {
                header: t("emailRules.import.status"),
                cell: (r) =>
                  t(
                    `emailRules.import.status.${r.status === "create" ? "create" : r.status === "duplicate" ? "duplicate" : "error"}`,
                  ),
              },
              {
                header: t("emailRules.form.pattern"),
                cell: (r) => (r.pattern === null ? t("common.none") : <code>{r.pattern}</code>),
              },
              {
                header: t("emailRules.import.problems"),
                cell: (r) =>
                  r.problems.length === 0
                    ? t("common.none")
                    : r.problems.map((p) => problemLabel(t, p)).join(", "),
              },
            ]}
          />
          {preview.total > preview.preview.length && (
            <p className="gd-hint">{t("emailRules.import.truncated")}</p>
          )}
        </div>
      )}
    </Section>
  );
}
