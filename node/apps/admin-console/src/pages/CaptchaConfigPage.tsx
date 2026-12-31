// Configuración de un sitio de captcha. Todo vive en el JSON `config` que valida el servidor: acá
// se precarga el formulario, se calculan las secciones que cambiaron, se muestra el resumen, se
// exige un motivo y se envía solo lo cambiado con `If-Match` (versión leída). Las respuestas de las
// adivinanzas son de solo escritura: nunca se guardan en el almacenamiento, no se loguean y se
// limpian al guardar.
import { useCallback, useEffect, useMemo, useState, type SyntheticEvent } from "react";
import { ApiError, tenantPath } from "../api/http";
import { num, record } from "../api/parse";
import {
  ActionStatus,
  Alert,
  Area,
  Check,
  ConfirmButton,
  Field,
  Notice,
  Section,
  Select,
  Skeleton,
} from "../components/ui";
import { InfoTip } from "../components/InfoTip";
import { Tabs } from "../components/Tabs";
import { CaptchaAnalyticsPanel } from "./CaptchaAnalyticsPanel";
import { CaptchaEventsPanel } from "./CaptchaEventsPanel";
import { CaptchaSnippetsPanel } from "./CaptchaSnippetsPanel";
import { CaptchaSummaryPanel } from "./CaptchaSummaryPanel";
import { useAction } from "../hooks/useAction";
import { DICTIONARIES, type MessageKey } from "../i18n";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";
import { Tour } from "../tour/Tour";
import { percent } from "./captcha-site-model";
import {
  APPEARANCES,
  CLICK_MODES,
  KINDS,
  LOCAL_KINDS,
  MIN_VERIFYING_MAX,
  ON_SUSPENDED,
  SIGNAL_WEIGHTS,
  WIDGET_MODES,
  PROMPT_LANGS,
  PROVIDERS,
  PROVIDER_RENDERS,
  changedSections,
  formFromConfig,
  loginUiWarnings,
  redacted,
  riddleChanges,
  sectionsOf,
  siteDetail,
  type FormState,
  type RiddleDraft,
  type SiteDetail,
} from "./captcha-config-model";

const REASON_MAX = 200;
const SECRET_MAX = 512;
let draftSeq = 0;

/** Acciones declaradas en el campo "separadas por coma" del formulario. */
const actionsOf = (enforced: string): string[] => enforced.split(/[\s,]+/).filter((a) => a !== "");

const isKey = (k: string): k is MessageKey => k in DICTIONARIES.es;

export function CaptchaConfigPage(props: {
  readonly siteId: string;
  readonly navigate: (path: string) => void;
}) {
  const { api, can, tenantId, describe } = useSession();
  const { t, locale } = useI18n();
  const canUpdate = can("captcha:update");
  const path = tenantPath(tenantId, `/captcha-sites/${encodeURIComponent(props.siteId)}`);
  const [site, setSite] = useState<SiteDetail | undefined>(undefined);
  const [initial, setInitial] = useState<FormState | undefined>(undefined);
  const [form, setForm] = useState<FormState | undefined>(undefined);
  const [loadError, setLoadError] = useState<string | undefined>(undefined);
  const [reviewing, setReviewing] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>(undefined);
  const [notice, setNotice] = useState<string | undefined>(undefined);
  const [problems, setProblems] = useState<readonly string[]>([]);
  const [conflict, setConflict] = useState(false);
  const [tab, setTab] = useState("config");
  const [clearing, setClearing] = useState(false);
  // Secreta del proveedor: solo escritura; vive en el estado hasta enviarla y nunca se precarga.
  const [secret, setSecret] = useState("");
  const [secretReason, setSecretReason] = useState("");
  const [secretProblem, setSecretProblem] = useState<string | undefined>(undefined);
  const secretAction = useAction();

  const adopt = useCallback((detail: SiteDetail) => {
    const next = formFromConfig(detail.config);
    setSite(detail);
    setInitial(next);
    setForm(next);
  }, []);

  const [tick, setTick] = useState(0);
  useEffect(() => {
    let cancelled = false;
    api
      .get(path, siteDetail)
      .then((detail) => {
        if (cancelled) return;
        setLoadError(undefined);
        adopt(detail);
      })
      .catch((e: unknown) => {
        if (!cancelled) setLoadError(describe(e) ?? t("err.generic"));
      });
    return () => {
      cancelled = true;
    };
  }, [api, path, adopt, describe, t, tick]);

  const problemText = (code: string): string => {
    const key = `captchaCfg.problem.${code}`;
    return isKey(key) ? t(key) : code;
  };

  const sections = useMemo(() => (form === undefined ? undefined : sectionsOf(form)), [form]);
  const changes = useMemo(
    () =>
      form === undefined || initial === undefined ? undefined : changedSections(initial, form),
    [form, initial],
  );

  if (loadError !== undefined) return <Alert message={loadError} />;
  if (site === undefined || form === undefined || initial === undefined) {
    return <Skeleton lines={6} />;
  }

  const set = (patch: Partial<FormState>): void => {
    setForm({ ...form, ...patch });
    setNotice(undefined);
  };
  const setRiddle = (key: string, patch: Partial<RiddleDraft>): void => {
    set({ riddles: form.riddles.map((r) => (r.key === key ? { ...r, ...patch } : r)) });
  };
  const ro = !canUpdate;

  function review(): void {
    setError(undefined);
    setProblems([]);
    setConflict(false);
    if (sections === undefined || changes === undefined) return;
    if (sections.errors.length > 0) {
      setProblems(sections.errors);
      return;
    }
    if (changes.names.length === 0) {
      setNotice(t("captchaCfg.noChanges"));
      return;
    }
    setNotice(undefined);
    setReviewing(true);
  }

  /** Borra la IP y el User-Agent en claro ya guardados (auditado por el servidor; fuera del flujo del diff). */
  async function clearClientData(): Promise<void> {
    setClearing(true);
    setError(undefined);
    setNotice(undefined);
    try {
      const res = await api.post(`${path}/events/clear-client-data`, {});
      const count = num(record(res.body)?.cleared) ?? 0;
      setNotice(t("captchaCfg.events.cleared", { count }));
    } catch (e) {
      setError(describe(e) ?? t("err.generic"));
    } finally {
      setClearing(false);
    }
  }

  /**
   * Carga o reemplaza la secreta del proveedor (endpoint propio, con step-up). Solo actualiza los
   * datos del sitio: los cambios sin guardar del formulario se conservan.
   */
  async function replaceSecret(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (site === undefined) return;
    secretAction.reset();
    const problem =
      secret === ""
        ? t("captchaCfg.gateway.secretRequired")
        : secretReason.trim() === ""
          ? t("captchaCfg.reasonRequired")
          : undefined;
    setSecretProblem(problem);
    if (problem !== undefined) return;
    const done = site.hasGatewaySecret
      ? t("captchaCfg.gateway.secretReplaced")
      : t("captchaCfg.gateway.secretLoaded");
    await secretAction.run(async () => {
      try {
        const res = await api.request(
          "PUT",
          `${path}/gateway-secret`,
          { secret, reason: secretReason.trim() },
          { "If-Match": `"${String(site.version)}"` },
        );
        const saved = siteDetail(res.body);
        if (saved === undefined) throw new ApiError(502);
        setSite(saved);
      } catch (e) {
        if (!(e instanceof ApiError && e.status === 412)) throw e;
        setConflict(true);
        return undefined;
      }
      setSecret("");
      setSecretReason("");
      return done;
    });
  }

  async function save(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (site === undefined || changes === undefined) return;
    if (reason.trim() === "") {
      setError(t("captchaCfg.reasonRequired"));
      return;
    }
    setBusy(true);
    setError(undefined);
    setProblems([]);
    try {
      const res = await api.patch(
        path,
        { reason: reason.trim(), config: changes.sections },
        { "If-Match": `"${String(site.version)}"` },
      );
      const saved = siteDetail(res.body);
      if (saved === undefined) throw new ApiError(502);
      // Los campos de respuesta se limpian: el formulario se rearma con lo que devolvió el servidor.
      adopt(saved);
      setReviewing(false);
      setReason("");
      setNotice(t("captchaCfg.saved", { version: saved.version }));
    } catch (e) {
      if (e instanceof ApiError && e.status === 412) {
        setConflict(true);
        setReviewing(false);
      } else if (e instanceof ApiError && e.status === 422) {
        setProblems(e.reasons);
        setError(e.reasons.length === 0 ? (describe(e) ?? undefined) : undefined);
        setReviewing(false);
      } else {
        setError(describe(e));
      }
    } finally {
      setBusy(false);
    }
  }

  // Resguardo del login propio: la consola no conoce el host de la login-ui (se sirve aparte), así
  // que en lugar de comprobarlo recuerda revisarlo; el servidor rechaza con el código exacto.
  const loginUiNotes = loginUiWarnings(form, site.allowedHosts);
  const rChanges = riddleChanges(initial, form);
  const before = sectionsOf(initial).values;
  const preview = changes === undefined ? "" : JSON.stringify(redacted(changes.sections), null, 2);

  const editor = (
    <>
      <Tour id="captcha-config" />
      {ro && <Notice message={t("captchaCfg.readOnly")} />}
      <Alert message={error} />
      <Notice message={notice} />
      {conflict && (
        <div role="alert" className="gd-alert">
          <p>{t("captchaCfg.conflict")}</p>
          <button
            type="button"
            className="gd-button"
            onClick={() => {
              setConflict(false);
              setReviewing(false);
              setTick((n) => n + 1);
            }}
          >
            {t("captchaCfg.reload")}
          </button>
        </div>
      )}
      {problems.length > 0 && (
        <div role="alert" className="gd-alert">
          <p>{t("captchaCfg.problems")}</p>
          <ul>
            {problems.map((p) => (
              <li key={p}>{problemText(p)}</li>
            ))}
          </ul>
        </div>
      )}
      {loginUiNotes.length > 0 && (
        <div role="note" className="gd-warning">
          <p>{t("captchaCfg.loginUi.warning")}</p>
          <ul>
            {loginUiNotes.map((p) => (
              <li key={p}>
                {p === "enforcedActions.loginUiHostCheck"
                  ? t("captchaCfg.loginUi.hostCheck", { hosts: site.allowedHosts.join(", ") })
                  : problemText(p)}
              </li>
            ))}
          </ul>
        </div>
      )}

      {!reviewing && (
        <>
          <Section title={t("captchaCfg.ladder")} tour="captcha-ladder">
            <p className="gd-hint">{t("captchaCfg.ladder.hint")}</p>
            {form.ladder.map((s, i) => (
              <div className="gd-filters" key={i}>
                <Field
                  label={t("captchaCfg.step.minScore", { n: i + 1 })}
                  type="number"
                  value={s.minScore}
                  disabled={ro}
                  onChange={(e) => {
                    set({
                      ladder: form.ladder.map((x, j) =>
                        j === i ? { ...x, minScore: e.target.value } : x,
                      ),
                    });
                  }}
                />
                <Select
                  label={t("captchaCfg.step.kind", { n: i + 1 })}
                  value={s.kind}
                  disabled={ro}
                  options={KINDS.map((k) => ({ value: k, label: t(`captchaCfg.kind.${k}`) }))}
                  onChange={(e) => {
                    set({
                      ladder: form.ladder.map((x, j) =>
                        j === i ? { ...x, kind: e.target.value } : x,
                      ),
                    });
                  }}
                />
                {!ro && (
                  <button
                    type="button"
                    className="gd-button gd-button--secondary"
                    onClick={() => {
                      set({ ladder: form.ladder.filter((_, j) => j !== i) });
                    }}
                  >
                    {t("captchaCfg.step.remove", { n: i + 1 })}
                  </button>
                )}
              </div>
            ))}
            {!ro && form.ladder.length < 8 && (
              <button
                type="button"
                className="gd-button gd-button--secondary"
                onClick={() => {
                  set({ ladder: [...form.ladder, { minScore: "", kind: "pow" }] });
                }}
              >
                {t("captchaCfg.step.add")}
              </button>
            )}
          </Section>

          <Section title={t("captchaCfg.pow")} tour="captcha-pow">
            <Field
              label={t("captchaCfg.powMin")}
              help={t("help.captcha.pow")}
              type="number"
              value={form.powMin}
              disabled={ro}
              onChange={(e) => {
                set({ powMin: e.target.value });
              }}
            />
            <Field
              label={t("captchaCfg.powMax")}
              type="number"
              value={form.powMax}
              disabled={ro}
              onChange={(e) => {
                set({ powMax: e.target.value });
              }}
            />
          </Section>

          <Section title={t("captchaCfg.slider")}>
            <Field
              label={t("captchaCfg.sliderTolerance")}
              type="number"
              value={form.sliderTolerance}
              disabled={ro}
              onChange={(e) => {
                set({ sliderTolerance: e.target.value });
              }}
            />
            <Field
              label={t("captchaCfg.sliderTrack")}
              type="number"
              value={form.sliderTrack}
              disabled={ro}
              onChange={(e) => {
                set({ sliderTrack: e.target.value });
              }}
            />
          </Section>

          <Section title={t("captchaCfg.minSolve")}>
            {LOCAL_KINDS.map((k) => (
              <Field
                key={k}
                label={t("captchaCfg.minSolveKind", { kind: t(`captchaCfg.kind.${k}`) })}
                type="number"
                value={form.minSolve[k] ?? ""}
                disabled={ro}
                onChange={(e) => {
                  set({ minSolve: { ...form.minSolve, [k]: e.target.value } });
                }}
              />
            ))}
          </Section>

          <Section title={t("captchaCfg.scoring")} tour="captcha-scoring">
            <Field
              label={t("captchaCfg.perFailure")}
              help={t("help.captcha.perFailure")}
              type="number"
              value={form.perFailure}
              disabled={ro}
              onChange={(e) => {
                set({ perFailure: e.target.value });
              }}
            />
          </Section>

          <Section title={t("captchaCfg.interaction")}>
            <p className="gd-hint">{t("captchaCfg.interaction.hint")}</p>
            <Select
              label={t("captchaCfg.clickMode")}
              value={form.clickMode}
              disabled={ro}
              options={CLICK_MODES.map((m) => ({
                value: m,
                label: t(`captchaCfg.clickMode.${m}`),
              }))}
              onChange={(e) => {
                set({ clickMode: e.target.value });
              }}
            />
            <Field
              label={t("captchaCfg.riskThreshold")}
              type="number"
              value={form.riskThreshold}
              disabled={ro}
              onChange={(e) => {
                set({ riskThreshold: e.target.value });
              }}
            />
          </Section>

          <Section title={t("captchaCfg.weights")}>
            <p className="gd-hint">{t("captchaCfg.weights.hint")}</p>
            {SIGNAL_WEIGHTS.map((k) => (
              <Field
                key={k}
                label={t(`captchaCfg.weight.${k}`)}
                type="number"
                value={form.weights[k] ?? ""}
                disabled={ro}
                onChange={(e) => {
                  set({ weights: { ...form.weights, [k]: e.target.value } });
                }}
              />
            ))}
          </Section>

          <Section title={t("captchaCfg.widget")} tour="captcha-widget">
            <p className="gd-hint">{t("captchaCfg.widget.hint")}</p>
            <Select
              label={t("captchaCfg.widgetMode")}
              help={t("help.captcha.widgetMode")}
              value={form.widgetMode}
              disabled={ro}
              options={WIDGET_MODES.map((m) => ({
                value: m,
                label: t(`captchaCfg.widgetMode.${m}`),
              }))}
              onChange={(e) => {
                set({ widgetMode: e.target.value });
              }}
            />
            <Select
              label={t("captchaCfg.providerRender")}
              help={t("help.captcha.providerRender")}
              value={form.providerRender}
              disabled={ro}
              options={PROVIDER_RENDERS.map((m) => ({
                value: m,
                label: t(`captchaCfg.providerRender.${m}`),
              }))}
              onChange={(e) => {
                set({ providerRender: e.target.value });
              }}
            />
            <Field
              label={t("captchaCfg.minVerifyingMs")}
              help={t("help.captcha.minVerifyingMs")}
              type="number"
              min={0}
              max={MIN_VERIFYING_MAX}
              step={100}
              value={form.minVerifyingMs}
              disabled={ro}
              onChange={(e) => {
                set({ minVerifyingMs: e.target.value });
              }}
            />
            <fieldset className="gd-fieldset">
              <legend>{t("captchaCfg.footer")}</legend>
              <p className="gd-hint">{t("captchaCfg.footer.hint")}</p>
              <Field
                label={t("captchaCfg.footerText")}
                maxLength={60}
                value={form.footerText}
                disabled={ro}
                onChange={(e) => {
                  set({ footerText: e.target.value });
                }}
              />
              <Field
                label={t("captchaCfg.footerLinkText")}
                maxLength={30}
                value={form.footerLinkText}
                disabled={ro}
                onChange={(e) => {
                  set({ footerLinkText: e.target.value });
                }}
              />
              <Field
                label={t("captchaCfg.footerLinkUrl")}
                type="url"
                maxLength={300}
                placeholder="https://example.com/privacidad"
                value={form.footerLinkUrl}
                disabled={ro}
                onChange={(e) => {
                  set({ footerLinkUrl: e.target.value });
                }}
              />
            </fieldset>
          </Section>

          <Section title={t("captchaCfg.suspended")}>
            <Select
              label={t("captchaCfg.onSuspended")}
              value={form.onSuspended}
              disabled={ro}
              options={ON_SUSPENDED.map((m) => ({
                value: m,
                label: t(`captchaCfg.onSuspended.${m}`),
              }))}
              onChange={(e) => {
                set({ onSuspended: e.target.value });
              }}
            />
            {form.onSuspended === "bypass" && (
              <div role="alert" className="gd-alert">
                <p>{t("captchaCfg.onSuspended.warning")}</p>
              </div>
            )}
          </Section>

          <Section title={t("captchaCfg.general")}>
            <Field
              label={t("captchaCfg.enforced")}
              value={form.enforced}
              disabled={ro}
              onChange={(e) => {
                set({ enforced: e.target.value });
              }}
            />
            <Check
              label={t("captchaCfg.bindIp")}
              checked={form.bindIp}
              disabled={ro}
              onChange={(e) => {
                set({ bindIp: e.target.checked });
              }}
            />
            <Field
              label={t("captchaCfg.defaultLocale")}
              value={form.defaultLocale}
              maxLength={2}
              disabled={ro}
              onChange={(e) => {
                set({ defaultLocale: e.target.value });
              }}
            />
          </Section>

          <Section title={t("captchaCfg.gateway")} tour="captcha-gateway">
            <p className="gd-hint">
              {site.hasGatewaySecret
                ? t("captchaCfg.gateway.secretSet")
                : t("captchaCfg.gateway.secretNone")}
            </p>
            {!ro && (
              <form
                onSubmit={(e) => {
                  void replaceSecret(e);
                }}
                noValidate
              >
                <Field
                  label={t("captchaCfg.gateway.secret")}
                  type="password"
                  autoComplete="new-password"
                  maxLength={SECRET_MAX}
                  value={secret}
                  onChange={(e) => {
                    setSecret(e.target.value);
                  }}
                />
                <Field
                  label={t("captchaCfg.gateway.secretReason")}
                  autoComplete="off"
                  maxLength={REASON_MAX}
                  value={secretReason}
                  onChange={(e) => {
                    setSecretReason(e.target.value);
                  }}
                />
                <Alert message={secretProblem} />
                <ActionStatus action={secretAction} />
                <p className="gd-hint">{t("captchaCfg.gateway.secretStepUp")}</p>
                <button
                  className="gd-button gd-button--secondary"
                  type="submit"
                  disabled={secretAction.busy}
                >
                  {site.hasGatewaySecret
                    ? t("captchaCfg.gateway.secretReplace")
                    : t("captchaCfg.gateway.secretLoad")}
                </button>
              </form>
            )}
            <p className="gd-hint">{t("captchaCfg.gateway.hint")}</p>
            <Select
              label={t("captchaCfg.gateway.provider")}
              help={t("help.captcha.gateway")}
              value={form.gatewayProvider}
              disabled={ro}
              options={PROVIDERS.map((p) => ({ value: p, label: p }))}
              onChange={(e) => {
                set({ gatewayProvider: e.target.value });
              }}
            />
            <Field
              label={t("captchaCfg.gateway.siteKey")}
              value={form.gatewaySiteKey}
              disabled={ro}
              onChange={(e) => {
                set({ gatewaySiteKey: e.target.value });
              }}
            />
            <Select
              label={t("captchaCfg.appearance")}
              value={form.gatewayAppearance}
              disabled={ro}
              options={APPEARANCES.map((a) => ({
                value: a,
                label: t(`captchaCfg.appearance.${a === "" ? "default" : a}`),
              }))}
              onChange={(e) => {
                set({ gatewayAppearance: e.target.value });
              }}
            />
            <Check
              label={t("captchaCfg.gateway.failover")}
              help={t("help.captcha.failover")}
              checked={form.gatewayFailover}
              disabled={ro}
              onChange={(e) => {
                set({ gatewayFailover: e.target.checked });
              }}
            />
            <Field
              label={t("captchaCfg.gateway.minScore")}
              help={t("help.captcha.minScore")}
              inputMode="decimal"
              value={form.gatewayMinScore}
              disabled={ro}
              onChange={(e) => {
                set({ gatewayMinScore: e.target.value });
              }}
            />
            <Field
              label={t("captchaCfg.gateway.extraBits")}
              help={t("help.captcha.extraBits")}
              type="number"
              min={0}
              max={8}
              value={form.gatewayExtraBits}
              disabled={ro}
              onChange={(e) => {
                set({ gatewayExtraBits: e.target.value });
              }}
            />
          </Section>

          <Section title={t("captchaCfg.rateLimit")}>
            <p className="gd-hint">{t("captchaCfg.rateLimit.hint")}</p>
            <Field
              label={t("captchaCfg.rate.issue")}
              type="number"
              min={1}
              max={100000}
              value={form.rateIssue}
              disabled={ro}
              onChange={(e) => {
                set({ rateIssue: e.target.value });
              }}
            />
            <Field
              label={t("captchaCfg.rate.redeem")}
              type="number"
              min={1}
              max={100000}
              value={form.rateRedeem}
              disabled={ro}
              onChange={(e) => {
                set({ rateRedeem: e.target.value });
              }}
            />
            <Field
              label={t("captchaCfg.rate.siteverify")}
              type="number"
              min={1}
              max={100000}
              value={form.rateSiteverify}
              disabled={ro}
              onChange={(e) => {
                set({ rateSiteverify: e.target.value });
              }}
            />
          </Section>

          <Section title={t("captchaCfg.escalation")}>
            <p className="gd-hint">
              {t("captchaCfg.escalation.hint")}{" "}
              <InfoTip label={t("captchaCfg.escalation")} text={t("help.captcha.escalation")} />
            </p>
            <Check
              label={t("captchaCfg.escalation.enabled")}
              checked={form.escEnabled}
              disabled={ro}
              onChange={(e) => {
                set({ escEnabled: e.target.checked });
              }}
            />
            <Field
              label={t("captchaCfg.escalation.window")}
              help={t("help.captcha.escWindow")}
              type="number"
              min={60}
              max={3600}
              value={form.escWindow}
              disabled={ro}
              onChange={(e) => {
                set({ escWindow: e.target.value });
              }}
            />
            <Field
              label={t("captchaCfg.escalation.every")}
              help={t("help.captcha.escEvery")}
              type="number"
              min={2}
              max={1000}
              value={form.escEvery}
              disabled={ro}
              onChange={(e) => {
                set({ escEvery: e.target.value });
              }}
            />
            <Field
              label={t("captchaCfg.escalation.powBits")}
              help={t("help.captcha.escPowBits")}
              type="number"
              min={0}
              max={8}
              value={form.escPowBits}
              disabled={ro}
              onChange={(e) => {
                set({ escPowBits: e.target.value });
              }}
            />
            <Field
              label={t("captchaCfg.escalation.requireGateway")}
              help={t("help.captcha.escRequireGateway")}
              type="number"
              min={1}
              max={100000}
              value={form.escRequireGateway}
              disabled={ro}
              onChange={(e) => {
                set({ escRequireGateway: e.target.value });
              }}
            />
            <Field
              label={t("captchaCfg.escalation.blockAt")}
              help={t("help.captcha.escBlockAt")}
              type="number"
              min={1}
              max={100000}
              value={form.escBlockAt}
              disabled={ro}
              onChange={(e) => {
                set({ escBlockAt: e.target.value });
              }}
            />
            <Field
              label={t("captchaCfg.escalation.failoverQuota")}
              help={t("help.captcha.escFailoverQuota")}
              type="number"
              min={0}
              max={20}
              value={form.escFailoverQuota}
              disabled={ro}
              onChange={(e) => {
                set({ escFailoverQuota: e.target.value });
              }}
            />
            {form.escRequireGateway.trim() !== "" && form.gatewaySiteKey.trim() === "" && (
              <p className="gd-hint">{t("captchaCfg.escalation.noGateway")}</p>
            )}
          </Section>

          <Section title={t("captchaCfg.events")}>
            <p className="gd-hint">{t("captchaCfg.events.hint")}</p>
            <Check
              label={t("captchaCfg.events.storeIp")}
              checked={form.storeIp}
              disabled={ro}
              onChange={(e) => {
                set({ storeIp: e.target.checked });
              }}
            />
            <Check
              label={t("captchaCfg.events.storeUa")}
              checked={form.storeUa}
              disabled={ro}
              onChange={(e) => {
                set({ storeUa: e.target.checked });
              }}
            />
            <Field
              label={t("captchaCfg.events.retention")}
              type="number"
              min={1}
              max={365}
              value={form.eventsRetention}
              disabled={ro}
              onChange={(e) => {
                set({ eventsRetention: e.target.value });
              }}
            />
            {(form.storeIp || form.storeUa || initial.storeIp || initial.storeUa) && (
              <div role="note" className="gd-warning">
                <p>{t("captchaCfg.events.warning")}</p>
              </div>
            )}
            {canUpdate && (
              <ConfirmButton
                label={t("captchaCfg.events.clear")}
                disabled={clearing}
                onConfirm={() => {
                  void clearClientData();
                }}
              />
            )}
          </Section>

          <Section title={t("captchaCfg.riddles")} tour="captcha-riddles">
            <p className="gd-hint">{t("captchaCfg.riddles.hint")}</p>
            {form.riddles.map((r, n) => {
              return (
                <fieldset key={r.key}>
                  <legend>{r.existing ? r.id : t("captchaCfg.riddle.newId", { n: n + 1 })}</legend>
                  {!r.existing && (
                    <Field
                      label={t("captchaCfg.riddle.id")}
                      value={r.id}
                      maxLength={32}
                      disabled={ro}
                      onChange={(e) => {
                        setRiddle(r.key, { id: e.target.value });
                      }}
                    />
                  )}
                  {PROMPT_LANGS.map((lang) => (
                    <Field
                      key={lang}
                      label={t("captchaCfg.riddle.prompt", { id: r.id, lang })}
                      value={r.prompts[lang] ?? ""}
                      maxLength={299}
                      disabled={ro}
                      onChange={(e) => {
                        setRiddle(r.key, { prompts: { ...r.prompts, [lang]: e.target.value } });
                      }}
                    />
                  ))}
                  <ul className="gd-chips">
                    {r.refs.map((ref, i) => {
                      const gone = r.removed.includes(ref);
                      const num = i + 1;
                      return (
                        <li key={ref}>
                          {gone
                            ? t("captchaCfg.riddle.answerRemoved", { n: num, id: r.id })
                            : t("captchaCfg.riddle.answerKept", { n: num, id: r.id })}{" "}
                          {!ro && (
                            <button
                              type="button"
                              className="gd-button gd-button--secondary"
                              onClick={() => {
                                setRiddle(r.key, {
                                  removed: gone
                                    ? r.removed.filter((x) => x !== ref)
                                    : [...r.removed, ref],
                                });
                              }}
                            >
                              {gone
                                ? t("captchaCfg.riddle.undoRemove", { n: num, id: r.id })
                                : t("captchaCfg.riddle.removeAnswer", { n: num, id: r.id })}
                            </button>
                          )}
                        </li>
                      );
                    })}
                  </ul>
                  <Area
                    label={t("captchaCfg.riddle.newAnswers", { id: r.id })}
                    hint={
                      r.existing
                        ? t("captchaCfg.riddle.newAnswersHint")
                        : t("captchaCfg.riddle.newAnswersRequired")
                    }
                    value={r.newAnswers}
                    disabled={ro}
                    autoComplete="off"
                    spellCheck={false}
                    onChange={(e) => {
                      setRiddle(r.key, { newAnswers: e.target.value });
                    }}
                  />
                  {!ro && (
                    <button
                      type="button"
                      className="gd-button gd-button--secondary gd-button--danger"
                      onClick={() => {
                        set({ riddles: form.riddles.filter((x) => x.key !== r.key) });
                      }}
                    >
                      {t("captchaCfg.riddle.remove", { id: r.id })}
                    </button>
                  )}
                </fieldset>
              );
            })}
            {!ro && form.riddles.length < 50 && (
              <button
                type="button"
                className="gd-button gd-button--secondary"
                onClick={() => {
                  draftSeq += 1;
                  set({
                    riddles: [
                      ...form.riddles,
                      {
                        key: `n${String(draftSeq)}`,
                        id: "",
                        existing: false,
                        prompts: {},
                        refs: [],
                        removed: [],
                        newAnswers: "",
                      },
                    ],
                  });
                }}
              >
                {t("captchaCfg.riddle.add")}
              </button>
            )}
          </Section>

          <details>
            <summary>{t("captchaCfg.json")}</summary>
            <Area
              label={t("captchaCfg.json.label")}
              hint={t("captchaCfg.json.hint")}
              value={preview}
              readOnly
              rows={10}
            />
          </details>

          {canUpdate && (
            <button
              type="button"
              className="gd-button"
              data-tour="captcha-save"
              disabled={busy}
              onClick={review}
            >
              {t("captchaCfg.review")}
            </button>
          )}
        </>
      )}

      {reviewing && changes !== undefined && (
        <Section title={t("captchaCfg.diff.title")}>
          <ul className="gd-diff">
            {changes.names
              .filter((n) => n !== "riddles")
              .map((n) => (
                <li key={n}>
                  <strong>{n}</strong>: <code>{n in before ? JSON.stringify(before[n]) : "∅"}</code>{" "}
                  → <code>{JSON.stringify(changes.sections[n])}</code>
                </li>
              ))}
            {changes.names.includes("riddles") &&
              rChanges.map((c) => (
                <li key={c.id}>
                  {t("captchaCfg.diff.riddle", {
                    id: c.id,
                    change:
                      c.kind === "added"
                        ? t("captchaCfg.diff.riddleAdded")
                        : c.kind === "removed"
                          ? t("captchaCfg.diff.riddleRemoved")
                          : t("captchaCfg.diff.riddleEdited", {
                              added: c.added,
                              removed: c.removed,
                            }),
                  })}
                </li>
              ))}
            {changes.names.includes("riddles") && rChanges.length === 0 && (
              <li>{t("captchaCfg.diff.riddleOrder")}</li>
            )}
          </ul>
          <form
            onSubmit={(e) => {
              void save(e);
            }}
            noValidate
          >
            <Field
              label={t("captchaCfg.reason")}
              value={reason}
              maxLength={REASON_MAX}
              autoComplete="off"
              onChange={(e) => {
                setReason(e.target.value);
              }}
            />
            <div className="gd-actions">
              <button className="gd-button" type="submit" disabled={busy}>
                {t("captchaCfg.confirm")}
              </button>
              <button
                type="button"
                className="gd-button gd-button--secondary"
                disabled={busy}
                onClick={() => {
                  setReviewing(false);
                }}
              >
                {t("captchaCfg.backToEdit")}
              </button>
            </div>
          </form>
        </Section>
      )}
    </>
  );

  return (
    <>
      <p>
        <a
          href="/captcha"
          onClick={(e) => {
            e.preventDefault();
            props.navigate("/captcha");
          }}
        >
          {t("captchaCfg.back")}
        </a>
      </p>
      <p>{t("captchaCfg.site", { name: site.name, version: site.version })}</p>
      <p>
        {t("captchaCfg.verifiedRate", {
          value: percent(site.verifiedRate ?? undefined, locale),
        })}
        <InfoTip label={t("captcha.col.verifiedRate")} text={t("captcha.verifiedRate.tip")} />
      </p>
      <Tabs
        label={t("captchaSite.tabs.label")}
        active={tab}
        onChange={setTab}
        tabs={[
          { id: "config", label: t("captchaSite.tab.config"), content: editor },
          {
            id: "summary",
            label: t("captchaSite.tab.summary"),
            content: <CaptchaSummaryPanel site={site} />,
          },
          {
            id: "events",
            label: t("captchaSite.tab.events"),
            content: (
              <CaptchaEventsPanel
                siteId={props.siteId}
                siteName={site.name}
                hostnames={site.allowedHosts}
              />
            ),
          },
          {
            id: "analytics",
            label: t("captchaSite.tab.analytics"),
            content: (
              <CaptchaAnalyticsPanel
                siteId={props.siteId}
                hostnames={site.allowedHosts}
                actions={actionsOf(initial.enforced)}
              />
            ),
          },
          {
            id: "integration",
            label: t("captchaSite.tab.integration"),
            content: (
              <CaptchaSnippetsPanel
                siteKey={site.siteKey}
                hostProvider={
                  initial.providerRender === "host" && initial.gatewaySiteKey !== ""
                    ? initial.gatewayProvider
                    : undefined
                }
              />
            ),
          },
        ]}
      />
    </>
  );
}
