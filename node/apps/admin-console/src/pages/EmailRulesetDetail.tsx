// Detalle de un ruleset de email (oleada 15a): estado (kill switch), cambio de modo con la opción de
// conservar el resultado, copia, exportación CSV, reglas (alta, edición, activar, borrar y restaurar,
// con la insignia "sin efecto"), probar un email e importar. Sin estilos en línea (CSP).
import { useCallback, useEffect, useState, type SyntheticEvent } from "react";
import {
  emailRule,
  emailRuleset,
  patternCheck,
  type EmailRule,
  type EmailRuleset,
  type PatternCheck,
} from "../api/email-rules-models";
import { text } from "../api/forms";
import { query, tenantPath } from "../api/http";
import { page } from "../api/parse";
import {
  ActionStatus,
  Alert,
  Area,
  Check,
  ConfirmButton,
  DataTable,
  Field,
  IncludeDeletedToggle,
  Section,
  Select,
} from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";
import { Tour } from "../tour/Tour";
import { draftBody, draftOf, EMPTY_DRAFT, type RuleDraft } from "./email-rule-draft";
import { EmailRuleImport, EmailRuleTest } from "./EmailRuleTools";
import { EmailRulesetPolicy } from "./EmailRulesetPolicy";
import { problemLabel } from "./email-rule-problems";
import type { MessageKey } from "../i18n";

const TARGETS = ["domain", "email"] as const;
const OPERATORS = ["equals", "not_equals", "suffix", "glob", "regex"] as const;
const EFFECTS = ["allow", "deny"] as const;

/** Descarga un texto como archivo (CSV exportado). */
function download(name: string, content: string): void {
  const url = URL.createObjectURL(new Blob([content], { type: "text/csv;charset=utf-8" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  document.body.append(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

export function EmailRulesetDetail(props: {
  readonly code: string;
  readonly onBack: (notice?: string) => void;
}) {
  const { api, can, tenantId } = useSession();
  const { t, when } = useI18n();
  const { code } = props;
  const root = tenantPath(tenantId, `/email-rulesets/${encodeURIComponent(code)}`);
  const [ruleset, setRuleset] = useState<EmailRuleset | undefined>(undefined);
  const [loadError, setLoadError] = useState<string | undefined>(undefined);
  const { describe } = useSession();
  const [withDeleted, setWithDeleted] = useState(false);
  const [version, setVersion] = useState(0);
  const action = useAction();
  const write = can("email-rules:write");

  const refresh = useCallback((): void => {
    setVersion((n) => n + 1);
  }, []);
  useEffect(() => {
    let cancelled = false;
    api
      .get(root, emailRuleset)
      .then((r) => {
        if (!cancelled) {
          setRuleset(r);
          setLoadError(undefined);
        }
      })
      .catch((e: unknown) => {
        if (!cancelled) setLoadError(describe(e));
      });
    return () => {
      cancelled = true;
    };
  }, [api, root, version, describe]);

  const rules = useList(
    (c) =>
      api.get(`${root}/rules${query({ cursor: c, includeDeleted: withDeleted })}`, page(emailRule)),
    `email-rules:${code}:${String(withDeleted)}:${String(version)}`,
  );

  const [draft, setDraft] = useState<RuleDraft>(EMPTY_DRAFT);
  const [editing, setEditing] = useState<EmailRule | undefined>(undefined);
  const [check, setCheck] = useState<PatternCheck | undefined>(undefined);
  const [changingMode, setChangingMode] = useState(false);
  const [invert, setInvert] = useState(true);
  const set = <K extends keyof RuleDraft>(key: K, value: RuleDraft[K]): void => {
    setDraft((d) => ({ ...d, [key]: value }));
    setCheck(undefined);
  };
  const afterChange = (): void => {
    refresh();
  };

  if (ruleset === undefined) {
    return (
      <>
        <Alert message={loadError} />
        <button
          type="button"
          className="gd-button gd-button--secondary"
          onClick={() => {
            props.onBack();
          }}
        >
          {t("emailRules.back")}
        </button>
        {loadError === undefined && <p>{t("common.loading")}</p>}
      </>
    );
  }
  const suspended = ruleset.status === "suspended";
  const otherMode = ruleset.mode === "allowlist" ? "denylist" : "allowlist";
  const modeLabel = (m: string): string =>
    t(m === "allowlist" ? "emailRules.mode.allowlist" : "emailRules.mode.denylist");
  const opts = (values: readonly string[], prefix: string): { value: string; label: string }[] =>
    values.map((v) => ({ value: v, label: t(`${prefix}.${v}` as MessageKey) }));

  async function saveRule(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const ok = await action.run(
      async () => {
        if (editing === undefined) await api.post(`${root}/rules`, draftBody(draft));
        else await api.patch(`${root}/rules/${encodeURIComponent(editing.id)}`, draftBody(draft));
      },
      editing === undefined ? t("emailRules.rule.created") : t("emailRules.rule.updated"),
    );
    if (ok) {
      setDraft(EMPTY_DRAFT);
      setEditing(undefined);
      setCheck(undefined);
      afterChange();
    }
  }

  async function validate(): Promise<void> {
    await action.run(async () => {
      const res = await api.post(
        tenantPath(tenantId, "/email-rulesets/validate-pattern"),
        draftBody(draft),
      );
      setCheck(patternCheck(res.body));
    });
  }

  async function copy(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const ok = await action.run(async () => {
      await api.post(`${root}/copy`, {
        code: text(data, "copyCode"),
        name: text(data, "copyName"),
        mode: text(data, "copyMode"),
      });
    }, t("emailRules.copied"));
    if (ok) form.reset();
  }

  const patch = (body: Record<string, unknown>, done: string): void => {
    void action
      .run(async () => {
        await api.patch(root, body);
      }, done)
      .then(afterChange);
  };

  return (
    <>
      <ActionStatus action={action} />
      <button
        type="button"
        className="gd-button gd-button--secondary"
        onClick={() => {
          props.onBack();
        }}
      >
        {t("emailRules.back")}
      </button>
      <Section
        title={t("emailRules.detail.title", { name: ruleset.name, code: ruleset.code })}
        tour="emailrules-detail"
      >
        <Tour id="email-rules-detail" />
        <p>
          {t("emailRules.detail.summary", {
            mode: modeLabel(ruleset.mode),
            version: ruleset.version,
            status: t(suspended ? "emailRules.status.suspended" : "emailRules.status.active"),
          })}
        </p>
        <p>
          {t("emailRules.detail.alias", {
            policy: t(
              ruleset.aliasPolicy === "deny" ? "emailRules.alias.deny" : "emailRules.alias.allow",
            ),
          })}
        </p>
        {ruleset.description !== null && <p>{ruleset.description}</p>}
        {suspended && <p className="gd-alert-inline">{t("emailRules.suspendedNotice")}</p>}
        {ruleset.ineffective.length > 0 && (
          <p className="gd-hint" data-testid="ineffective-summary">
            {t("emailRules.ineffective.text", { count: ruleset.ineffective.length })}
          </p>
        )}
        <span className="gd-row-actions">
          {write && (
            <button
              type="button"
              className="gd-button gd-button--secondary"
              disabled={action.busy}
              onClick={() => {
                patch(
                  { status: suspended ? "active" : "suspended" },
                  suspended ? t("emailRules.activated") : t("emailRules.suspended"),
                );
              }}
            >
              {suspended ? t("emailRules.reactivate") : t("emailRules.suspend")}
            </button>
          )}
          {write && (
            <button
              type="button"
              className="gd-button gd-button--secondary"
              onClick={() => {
                setChangingMode((v) => !v);
              }}
            >
              {t("emailRules.mode.change")}
            </button>
          )}
          <button
            type="button"
            className="gd-button gd-button--secondary"
            data-tour="emailrules-export"
            disabled={action.busy}
            onClick={() => {
              void action.run(async () => {
                download(`email-rules-${code}.csv`, await api.getText(`${root}/rules/export`));
              }, t("emailRules.exported"));
            }}
          >
            {t("emailRules.export")}
          </button>
          {write && (
            <ConfirmButton
              label={t("emailRules.deleteRuleset", { code })}
              onConfirm={() => {
                void action
                  .run(async () => {
                    await api.delete(root);
                  }, t("emailRules.rulesetDeleted"))
                  .then((ok) => {
                    if (ok) props.onBack(t("emailRules.rulesetDeleted"));
                  });
              }}
            />
          )}
        </span>
        {changingMode && (
          <section
            role="group"
            aria-label={t("emailRules.mode.changeTitle", { mode: modeLabel(otherMode) })}
          >
            <h3>{t("emailRules.mode.changeTitle", { mode: modeLabel(otherMode) })}</h3>
            <Check
              label={t("emailRules.mode.invert")}
              checked={invert}
              onChange={(e) => {
                setInvert(e.target.checked);
              }}
            />
            <p className="gd-hint">{t("emailRules.mode.invertHint")}</p>
            <button
              type="button"
              className="gd-button"
              disabled={action.busy}
              onClick={() => {
                void action
                  .run(async () => {
                    await api.patch(root, {
                      mode: otherMode,
                      ...(invert ? { invertEffects: true } : {}),
                    });
                  }, t("emailRules.mode.changed"))
                  .then((ok) => {
                    if (ok) {
                      setChangingMode(false);
                      afterChange();
                    }
                  });
              }}
            >
              {t("emailRules.mode.apply")}
            </button>
          </section>
        )}
      </Section>

      <EmailRulesetPolicy
        key={ruleset.version}
        root={root}
        ruleset={ruleset}
        write={write}
        onChanged={(notice) => {
          void action.run(() => Promise.resolve(), notice);
          afterChange();
        }}
      />

      <Section title={t("emailRules.rules.title", { code })} tour="emailrules-rules">
        <IncludeDeletedToggle checked={withDeleted} onChange={setWithDeleted} />
        <DataTable
          caption={t("emailRules.rules.caption", { code })}
          list={rules}
          rowKey={(r) => r.id}
          empty={t("emailRules.rules.empty")}
          columns={[
            { header: t("emailRules.col.priority"), cell: (r) => String(r.priority) },
            {
              header: t("emailRules.col.effect"),
              cell: (r) => t(`emailRules.effect.${r.effect === "deny" ? "deny" : "allow"}`),
            },
            {
              header: t("emailRules.col.target"),
              cell: (r) => t(`emailRules.target.${r.target === "email" ? "email" : "domain"}`),
            },
            {
              header: t("emailRules.col.operator"),
              cell: (r) =>
                t(`emailRules.op.${OPERATORS.find((o) => o === r.operator) ?? "equals"}`),
            },
            {
              header: t("emailRules.col.pattern"),
              cell: (r) => (
                <>
                  <code>{r.pattern}</code>
                  {r.noEffect !== null && (
                    <span
                      className="gd-hint"
                      title={t(
                        r.noEffect === "shadowed"
                          ? "emailRules.noEffect.shadowed"
                          : "emailRules.noEffect.default-effect",
                      )}
                    >
                      {" "}
                      [{t("emailRules.badge.noEffect")}]
                    </span>
                  )}
                </>
              ),
            },
            {
              header: t("emailRules.col.reason"),
              cell: (r) => r.reason ?? t("common.none"),
            },
            {
              header: t("emailRules.col.flags"),
              cell: (r) =>
                [
                  r.caseSensitive ? t("emailRules.flag.caseSensitive") : "",
                  r.matchSubdomains ? t("emailRules.flag.subdomains") : "",
                ]
                  .filter((x) => x !== "")
                  .join(", ") || t("common.none"),
            },
            {
              header: t("emailRules.col.validity"),
              cell: (r) =>
                r.validFrom === null && r.validUntil === null
                  ? t("emailRules.validity.open")
                  : t("emailRules.validity.range", {
                      from: r.validFrom === null ? "…" : when(r.validFrom),
                      until: r.validUntil === null ? "…" : when(r.validUntil),
                    }),
            },
            {
              header: t("emailRules.col.status"),
              cell: (r) =>
                t(
                  `emailRules.ruleStatus.${(["active", "inactive", "scheduled", "expired", "deleted"] as const).find((s) => s === r.status) ?? "inactive"}`,
                ),
            },
            {
              header: t("emailRules.col.actions"),
              cell: (r) =>
                !write ? null : r.deletedAt !== null ? (
                  <button
                    type="button"
                    className="gd-button gd-button--secondary"
                    disabled={action.busy}
                    onClick={() => {
                      void action
                        .run(async () => {
                          await api.post(`${root}/rules/${encodeURIComponent(r.id)}/restore`);
                        }, t("emailRules.rule.restored"))
                        .then(afterChange);
                    }}
                  >
                    {t("emailRules.rule.restore", { pattern: r.pattern })}
                  </button>
                ) : (
                  <span className="gd-row-actions">
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      onClick={() => {
                        setEditing(r);
                        setDraft(draftOf(r));
                        setCheck(undefined);
                      }}
                    >
                      {t("emailRules.rule.edit", { pattern: r.pattern })}
                    </button>
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      disabled={action.busy}
                      onClick={() => {
                        void action
                          .run(
                            async () => {
                              await api.patch(`${root}/rules/${encodeURIComponent(r.id)}`, {
                                active: !r.active,
                              });
                            },
                            r.active
                              ? t("emailRules.rule.deactivated")
                              : t("emailRules.rule.activated"),
                          )
                          .then(afterChange);
                      }}
                    >
                      {r.active
                        ? t("emailRules.rule.deactivate", { pattern: r.pattern })
                        : t("emailRules.rule.activate", { pattern: r.pattern })}
                    </button>
                    <ConfirmButton
                      label={t("emailRules.rule.delete", { pattern: r.pattern })}
                      onConfirm={() => {
                        void action
                          .run(async () => {
                            await api.delete(`${root}/rules/${encodeURIComponent(r.id)}`);
                          }, t("emailRules.rule.deleted"))
                          .then(afterChange);
                      }}
                    />
                  </span>
                ),
            },
          ]}
        />
      </Section>

      {write && (
        <Section
          title={
            editing === undefined ? t("emailRules.form.newTitle") : t("emailRules.form.editTitle")
          }
        >
          <form
            onSubmit={(e) => {
              void saveRule(e);
            }}
            noValidate
          >
            <Select
              label={t("emailRules.col.target")}
              name="target"
              value={draft.target}
              onChange={(e) => {
                set("target", e.target.value);
              }}
              options={opts(TARGETS, "emailRules.target")}
            />
            <Select
              label={t("emailRules.col.operator")}
              name="operator"
              value={draft.operator}
              onChange={(e) => {
                set("operator", e.target.value);
              }}
              options={opts(OPERATORS, "emailRules.op")}
            />
            <Field
              label={t("emailRules.form.pattern")}
              name="pattern"
              hint={t("emailRules.form.patternHint")}
              help={t("help.emailRules.pattern")}
              maxLength={256}
              value={draft.pattern}
              onChange={(e) => {
                set("pattern", e.target.value);
              }}
              required
            />
            <Select
              label={t("emailRules.col.effect")}
              name="effect"
              value={draft.effect}
              onChange={(e) => {
                set("effect", e.target.value);
              }}
              options={opts(EFFECTS, "emailRules.effect")}
            />
            <Field
              label={t("emailRules.form.priority")}
              name="priority"
              type="number"
              min={0}
              max={100000}
              value={draft.priority}
              onChange={(e) => {
                set("priority", e.target.value);
              }}
            />
            <Check
              label={t("emailRules.form.caseSensitive")}
              checked={draft.caseSensitive}
              onChange={(e) => {
                set("caseSensitive", e.target.checked);
              }}
            />
            <Check
              label={t("emailRules.form.subdomains")}
              checked={draft.matchSubdomains}
              onChange={(e) => {
                set("matchSubdomains", e.target.checked);
              }}
            />
            <Field
              label={t("emailRules.form.validFrom")}
              name="validFrom"
              type="datetime-local"
              value={draft.validFrom}
              onChange={(e) => {
                set("validFrom", e.target.value);
              }}
            />
            <Field
              label={t("emailRules.form.validUntil")}
              name="validUntil"
              type="datetime-local"
              value={draft.validUntil}
              onChange={(e) => {
                set("validUntil", e.target.value);
              }}
            />
            <Check
              label={t("emailRules.form.active")}
              checked={draft.active}
              onChange={(e) => {
                set("active", e.target.checked);
              }}
            />
            <Area
              label={t("emailRules.form.description")}
              name="description"
              maxLength={500}
              value={draft.description}
              onChange={(e) => {
                set("description", e.target.value);
              }}
            />
            <Field
              label={t("emailRules.form.reason")}
              name="reason"
              maxLength={255}
              value={draft.reason}
              onChange={(e) => {
                set("reason", e.target.value);
              }}
            />
            {check !== undefined && (
              <p role="status" className={check.valid ? "gd-notice" : "gd-alert"}>
                {check.valid
                  ? t("emailRules.form.valid", { pattern: check.pattern ?? "" })
                  : t("emailRules.form.invalid", {
                      problems: check.problems.map((p) => problemLabel(t, p)).join(", "),
                    })}
              </p>
            )}
            <span className="gd-row-actions">
              <button className="gd-button" type="submit" disabled={action.busy}>
                {editing === undefined ? t("emailRules.form.create") : t("emailRules.form.save")}
              </button>
              <button
                type="button"
                className="gd-button gd-button--secondary"
                disabled={action.busy}
                onClick={() => {
                  void validate();
                }}
              >
                {t("emailRules.form.validate")}
              </button>
              {editing !== undefined && (
                <button
                  type="button"
                  className="gd-button gd-button--secondary"
                  onClick={() => {
                    setEditing(undefined);
                    setDraft(EMPTY_DRAFT);
                    setCheck(undefined);
                  }}
                >
                  {t("emailRules.form.cancelEdit")}
                </button>
              )}
            </span>
          </form>
        </Section>
      )}

      <EmailRuleTest root={root} draft={write ? draft : undefined} />

      {write && (
        <>
          <EmailRuleImport root={root} code={code} onApplied={afterChange} />
          <Section title={t("emailRules.copy.title")}>
            <form
              onSubmit={(e) => {
                void copy(e);
              }}
              noValidate
            >
              <Field
                label={t("emailRules.field.code")}
                name="copyCode"
                hint={t("emailRules.field.codeHint")}
                maxLength={64}
                required
              />
              <Field label={t("emailRules.field.name")} name="copyName" maxLength={120} required />
              <Select
                label={t("emailRules.field.mode")}
                name="copyMode"
                defaultValue={ruleset.mode}
                options={[
                  { value: "allowlist", label: t("emailRules.mode.allowlist") },
                  { value: "denylist", label: t("emailRules.mode.denylist") },
                ]}
              />
              <button className="gd-button" type="submit" disabled={action.busy}>
                {t("emailRules.copy.button")}
              </button>
            </form>
          </Section>
        </>
      )}
    </>
  );
}
