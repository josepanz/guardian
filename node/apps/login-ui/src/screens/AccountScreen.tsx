// "Mi cuenta": autoservicio sobre la sesión BFF (cookies HttpOnly, CSRF automático). Cubre perfil,
// factores (TOTP, código por correo o SMS, passkey), códigos de recuperación, sesiones y cambio de
// contraseña. Resuelve el MFA `optional` sin factores: el usuario enrola desde acá. Reglas:
//  - sin sesión, la pantalla inicia el login BFF del servidor (una sola vez; con `?login=failed`
//    muestra el error y un botón, para no entrar en un bucle);
//  - una operación sensible que el servidor rechaza con `insufficient_user_authentication` (RFC 9470)
//    muestra el aviso y un botón que reautentica pidiendo el `acr` y el `max_age` indicados;
//  - los códigos de recuperación se muestran una sola vez al recibirlos y no se conservan.
import { browserSupportsWebAuthn, startRegistration } from "@simplewebauthn/browser";
import { useEffect, useState, type SyntheticEvent } from "react";
import {
  AccountError,
  StepUpRequiredError,
  type AccountApi,
  type AccountFactor,
  type AccountSession,
  type Me,
  type MyLegal,
  type StepUpChallenge,
  type TotpSetup,
} from "../api/account";
import { readValues, splitReason } from "../api/attributes";
import { Alert } from "../components/Alert";
import { AttributeFields } from "../components/AttributeFields";
import { Field } from "../components/Field";
import { Layout } from "../components/Layout";
import { QrCode } from "../components/QrCode";
import { useI18n } from "../i18n/I18nProvider";
import type { MessageKey } from "../i18n";
import { Notice } from "../components/Notice";
import { PasswordExpiryText } from "./account-notices";
import { CodeForm } from "./CodeForm";
import { reasonKeys } from "./PasswordFields";

type Wizard =
  | { readonly kind: "none" }
  | { readonly kind: "totp"; readonly setup: TotpSetup }
  | {
      readonly kind: "otp";
      readonly type: "email" | "sms";
      readonly factorId?: string;
      readonly destination?: string | null;
    }
  | { readonly kind: "passkey" };

type Phase = "loading" | "anonymous" | "failed" | "ready";

/** URL del login BFF del servidor; con `stepUp` pide `acr_values` y `max_age` (RFC 9470). */
export function bffLoginUrl(clientId: string, returnTo: string, stepUp?: StepUpChallenge): string {
  const q = new URLSearchParams({ client_id: clientId, return_to: returnTo });
  if (stepUp?.acr !== undefined) q.set("acr_values", stepUp.acr);
  if (stepUp?.maxAge !== undefined) q.set("max_age", String(stepUp.maxAge));
  return `/v1/bff/login?${q.toString()}`;
}

const FACTOR_LABEL: Readonly<Record<AccountFactor["type"], MessageKey>> = {
  totp: "account.factor.totp",
  email: "account.factor.email",
  sms: "account.factor.sms",
  webauthn: "account.factor.webauthn",
};

const ADD_LABEL: Readonly<Record<AccountFactor["type"], MessageKey>> = {
  totp: "enroll.choose.totp",
  email: "enroll.choose.email",
  sms: "enroll.choose.sms",
  webauthn: "enroll.choose.webauthn",
};

function when(iso: string, lang: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "" : date.toLocaleString(lang);
}

export function AccountScreen(props: {
  readonly api: AccountApi;
  readonly clientId: string;
  readonly go: (url: string) => void;
  readonly loginFailed: boolean;
}) {
  const { api, clientId, go, loginFailed } = props;
  const { t, lang } = useI18n();
  const [phase, setPhase] = useState<Phase>("loading");
  const [me, setMe] = useState<Me | undefined>(undefined);
  const [sessions, setSessions] = useState<readonly AccountSession[]>([]);
  // Sesiones que ESTA pantalla ya revocó: salen de la lista al instante y no vuelven aunque una lectura
  // posterior (réplica, caché intermedia) todavía las traiga; una sesión revocada no resucita.
  const [revoked, setRevoked] = useState<ReadonlySet<string>>(() => new Set());
  const [legal, setLegal] = useState<MyLegal | undefined>(undefined);
  const [wizard, setWizard] = useState<Wizard>({ kind: "none" });
  const [codes, setCodes] = useState<readonly string[] | undefined>(undefined);
  const [stepUp, setStepUp] = useState<StepUpChallenge | undefined>(undefined);
  const [error, setError] = useState<string | undefined>(undefined);
  const [notice, setNotice] = useState<string | undefined>(undefined);
  const [passwordErrors, setPasswordErrors] = useState<readonly string[]>([]);
  const [nameError, setNameError] = useState<string | undefined>(undefined);
  const [attrErrors, setAttrErrors] = useState<Readonly<Record<string, string>>>({});
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let cancelled = false;
    Promise.all([api.me(), api.sessions()])
      .then(([profile, list]) => {
        if (cancelled) return;
        setMe(profile);
        setSessions(list);
        setPhase("ready");
        // Aceptaciones: informativas, no bloquean la pantalla si no se pueden leer.
        api
          .legal()
          .then((l) => {
            if (!cancelled) setLegal(l);
          })
          .catch(() => undefined);
      })
      .catch((e: unknown) => {
        if (!cancelled)
          setPhase(e instanceof AccountError && e.status === 401 ? "anonymous" : "failed");
      });
    return () => {
      cancelled = true;
    };
  }, [api]);

  useEffect(() => {
    // Sin sesión: se inicia el login BFF una sola vez (con `login=failed` no, para no hacer bucle).
    if (phase === "anonymous" && !loginFailed) go(bffLoginUrl(clientId, "/account"));
  }, [phase, loginFailed, clientId, go]);

  /** Ejecuta una acción; traduce step-up, sesión perdida y errores a mensajes genéricos. */
  async function run(action: () => Promise<void>): Promise<void> {
    setBusy(true);
    setError(undefined);
    setNotice(undefined);
    setPasswordErrors([]);
    try {
      await action();
    } catch (e) {
      if (e instanceof StepUpRequiredError) setStepUp(e.challenge);
      else if (e instanceof AccountError && e.status === 401) setPhase("anonymous");
      else if (e instanceof AccountError && e.status === 409) setError(t("account.error.conflict"));
      else if (e instanceof AccountError && e.status === 403) setError(t("account.error.denied"));
      else if (e instanceof AccountError && e.status === 429) setError(t("mfa.error.rateLimited"));
      else setError(t("account.error.generic"));
    } finally {
      setBusy(false);
    }
  }

  async function refresh(): Promise<void> {
    const [profile, list] = await Promise.all([api.me(), api.sessions()]);
    setMe(profile);
    setSessions(list);
  }

  /** Cierra un alta de factor: refresca y muestra los códigos de recuperación si llegaron. */
  async function enrolled(newCodes: readonly string[]): Promise<void> {
    setWizard({ kind: "none" });
    setStepUp(undefined);
    setNotice(t("account.factor.added"));
    if (newCodes.length > 0) setCodes(newCodes);
    await refresh();
  }

  function beginAdd(type: AccountFactor["type"]): void {
    void run(async () => {
      setStepUp(undefined);
      if (type === "totp") setWizard({ kind: "totp", setup: await api.beginTotp() });
      else if (type === "webauthn") setWizard({ kind: "passkey" });
      else setWizard({ kind: "otp", type });
    });
  }

  function sendOtp(event: SyntheticEvent<HTMLFormElement>, type: "email" | "sms"): void {
    event.preventDefault();
    const phone = new FormData(event.currentTarget).get("phone");
    void run(async () => {
      const sent = await api.beginOtp(
        type,
        type === "sms" && typeof phone === "string" ? phone.trim() : undefined,
      );
      setWizard({ kind: "otp", type, factorId: sent.factorId, destination: sent.destination });
    });
  }

  function addPasskey(event: SyntheticEvent<HTMLFormElement>): void {
    event.preventDefault();
    const label = new FormData(event.currentTarget).get("label");
    void run(async () => {
      const options = await api.webauthnOptions();
      let response;
      try {
        response = await startRegistration({
          optionsJSON: options as Parameters<typeof startRegistration>[0]["optionsJSON"],
        });
      } catch {
        setError(t("enroll.error"));
        return;
      }
      const trimmed = typeof label === "string" ? label.trim() : "";
      await enrolled(await api.webauthnVerify(response, trimmed === "" ? undefined : trimmed));
    });
  }

  function saveName(event: SyntheticEvent<HTMLFormElement>): void {
    event.preventDefault();
    const name = new FormData(event.currentTarget).get("displayName");
    if (typeof name !== "string") return;
    void (async () => {
      setBusy(true);
      setError(undefined);
      setNotice(undefined);
      setNameError(undefined);
      try {
        await api.updateName(name);
        setNotice(t("account.name.saved"));
        await refresh();
      } catch (e) {
        if (e instanceof AccountError && e.status === 401) setPhase("anonymous");
        else if (e instanceof AccountError && e.status === 400)
          setNameError(t("account.name.invalid"));
        else if (e instanceof AccountError && e.status === 429)
          setError(t("mfa.error.rateLimited"));
        else setError(t("account.error.generic"));
      } finally {
        setBusy(false);
      }
    })();
  }

  function saveAttributes(event: SyntheticEvent<HTMLFormElement>): void {
    event.preventDefault();
    if (me === undefined) return;
    const patch = readValues(
      me.attributes.fields,
      new FormData(event.currentTarget),
      me.attributes.values,
    );
    if (Object.keys(patch).length === 0) return;
    void (async () => {
      setBusy(true);
      setError(undefined);
      setNotice(undefined);
      setAttrErrors({});
      try {
        await api.updateAttributes(patch);
        setNotice(t("account.attributes.saved"));
        await refresh();
      } catch (e) {
        if (e instanceof AccountError && e.status === 401) setPhase("anonymous");
        else if (e instanceof AccountError && e.status === 422) {
          const byField: Record<string, string> = {};
          for (const r of e.reasons) {
            const s = splitReason(r);
            if (s !== undefined) byField[s.field] = t(`attr.reason.${s.reason}` as MessageKey);
          }
          setAttrErrors(byField);
          setError(t("account.attributes.error"));
        } else if (e instanceof AccountError && e.status === 429)
          setError(t("mfa.error.rateLimited"));
        else setError(t("account.error.generic"));
      } finally {
        setBusy(false);
      }
    })();
  }

  function changePassword(event: SyntheticEvent<HTMLFormElement>): void {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const current = data.get("current");
    const next = data.get("next");
    if (typeof current !== "string" || typeof next !== "string") return;
    void (async () => {
      setBusy(true);
      setError(undefined);
      setNotice(undefined);
      setPasswordErrors([]);
      try {
        await api.changePassword(current, next);
        form.reset();
        setStepUp(undefined);
        setNotice(t("account.password.done"));
        await refresh();
      } catch (e) {
        if (e instanceof StepUpRequiredError) setStepUp(e.challenge);
        else if (e instanceof AccountError && e.status === 401) setPhase("anonymous");
        else if (e instanceof AccountError && e.status === 422) {
          setPasswordErrors(reasonKeys(e.reasons).map((k) => t(k)));
        } else if (e instanceof AccountError && e.status === 403) {
          setError(t("account.password.wrong"));
        } else setError(t("account.error.generic"));
      } finally {
        setBusy(false);
      }
    })();
  }

  if (phase === "loading") {
    return (
      <Layout screen="account" title={t("account.title")}>
        <p>{t("common.loading")}</p>
      </Layout>
    );
  }
  if (phase === "anonymous" || phase === "failed" || me === undefined) {
    return (
      <Layout screen="account" title={t("account.title")}>
        <Alert message={loginFailed || phase === "failed" ? t("account.error.login") : undefined} />
        {phase === "anonymous" && (
          <button
            className="gd-button"
            type="button"
            onClick={() => {
              go(bffLoginUrl(clientId, "/account"));
            }}
          >
            {t("account.login")}
          </button>
        )}
      </Layout>
    );
  }

  const usable = me.mfa.factors.filter((f) => f.usable);
  const visibleSessions = sessions.filter((s) => !revoked.has(s.id));
  const back = (
    <button
      type="button"
      className="gd-button gd-button--secondary"
      onClick={() => {
        setWizard({ kind: "none" });
        setError(undefined);
      }}
    >
      {t("enroll.back")}
    </button>
  );

  return (
    <Layout screen="account" title={t("account.title")} wide>
      <Alert message={error} />
      {notice !== undefined && (
        <p role="status" className="gd-notice">
          {notice}
        </p>
      )}
      {(me.passwordExpiryWarning || me.missingName) && (
        <section aria-label={t("account.banner.title")}>
          {me.passwordExpiryWarning && me.hasPassword && (
            <Notice>
              <PasswordExpiryText
                days={me.passwordDaysRemaining ?? 0}
                expiresAt={me.passwordExpiresAt}
              />{" "}
              <a className="gd-button gd-button--secondary" href="#account-password">
                {t("account.password.change")}
              </a>
            </Notice>
          )}
          {me.missingName && (
            <Notice>
              {t("notice.name")}{" "}
              <a className="gd-button gd-button--secondary" href="#account-profile">
                {t("notice.completeName")}
              </a>
            </Notice>
          )}
        </section>
      )}
      {stepUp !== undefined && (
        <section aria-label={t("account.stepup.title")} className="gd-stepup">
          <p>{t("account.stepup.body")}</p>
          <button
            className="gd-button"
            type="button"
            onClick={() => {
              go(bffLoginUrl(clientId, "/account", stepUp));
            }}
          >
            {t("account.stepup.action")}
          </button>
        </section>
      )}
      {codes !== undefined && (
        <section aria-label={t("recovery.title")}>
          <h2>{t("recovery.title")}</h2>
          <p>{t("recovery.body")}</p>
          <ul className="gd-recovery-codes" aria-label={t("recovery.list")}>
            {codes.map((code) => (
              <li key={code}>
                <code>{code}</code>
              </li>
            ))}
          </ul>
          <button
            className="gd-button"
            type="button"
            onClick={() => {
              setCodes(undefined);
            }}
          >
            {t("recovery.continue")}
          </button>
        </section>
      )}

      <section aria-labelledby="account-profile">
        <h2 id="account-profile">{t("account.profile")}</h2>
        <dl className="gd-profile">
          <dt>{t("login.email")}</dt>
          <dd>{me.email}</dd>
          <dt>{t("account.name")}</dt>
          <dd>{me.displayName ?? t("account.name.missing")}</dd>
          <dt>{t("account.tenant")}</dt>
          <dd>{me.tenant.name}</dd>
        </dl>
        <form onSubmit={saveName} noValidate aria-busy={busy}>
          <Field
            key={me.displayName ?? ""}
            label={t("account.name.label")}
            name="displayName"
            type="text"
            autoComplete="name"
            maxLength={100}
            defaultValue={me.displayName ?? ""}
            error={nameError}
            required
          />
          <p className="gd-hint">{t("account.name.hint")}</p>
          <p className="gd-hint">{t("account.email.fixed")}</p>
          <button className="gd-button" type="submit" disabled={busy}>
            {t("account.name.save")}
          </button>
        </form>
      </section>

      {me.attributes.fields.length > 0 && (
        <section aria-labelledby="account-attributes">
          <h2 id="account-attributes">{t("account.attributes.title")}</h2>
          <p className="gd-hint">{t("account.attributes.hint")}</p>
          <form
            key={JSON.stringify(me.attributes.values)}
            onSubmit={saveAttributes}
            noValidate
            aria-busy={busy}
          >
            <AttributeFields
              fields={me.attributes.fields}
              values={me.attributes.values}
              errors={attrErrors}
            />
            <button className="gd-button" type="submit" disabled={busy}>
              {t("account.attributes.save")}
            </button>
          </form>
        </section>
      )}

      {legal !== undefined && (legal.accepted.length > 0 || legal.pending.length > 0) && (
        <section aria-labelledby="account-legal">
          <h2 id="account-legal">{t("account.legal.title")}</h2>
          <ul className="gd-legal">
            {legal.accepted.map((a) => (
              <li key={a.documentId}>
                {t("account.legal.entry", {
                  name: t(a.type === "terms" ? "terms.type.terms" : "terms.type.privacy"),
                  version: String(a.version),
                  date: when(a.acceptedAt, lang),
                })}
                {!a.current && <span className="gd-hint"> {t("account.legal.old")}</span>}
              </li>
            ))}
          </ul>
          {legal.pending.map((p) => (
            <Notice key={p.id}>
              {t("account.legal.pending", {
                name: t(p.type === "terms" ? "terms.type.terms" : "terms.type.privacy"),
                version: String(p.version),
              })}
            </Notice>
          ))}
        </section>
      )}

      <section aria-labelledby="account-security">
        <h2 id="account-security">{t("account.security")}</h2>
        <p className="gd-hint">{t(`account.mfa.mode.${me.mfa.mode}`)}</p>
        {me.mfa.passkeyLogin && <p className="gd-hint">{t("account.passkeyLogin")}</p>}
        {me.mfa.factors.length === 0 ? (
          <p>{t("account.factors.none")}</p>
        ) : (
          <ul className="gd-list" aria-label={t("account.factors")}>
            {me.mfa.factors.map((f) => (
              <li key={f.id}>
                <span>
                  {t(FACTOR_LABEL[f.type])}
                  {(f.label ?? f.destination) !== null && ` · ${f.label ?? f.destination ?? ""}`}
                  {!f.usable && ` · ${t("account.factor.disabled")}`}
                </span>
                <button
                  type="button"
                  className="gd-button gd-button--secondary"
                  disabled={busy}
                  onClick={() => {
                    void run(async () => {
                      await api.removeFactor(f.id);
                      setStepUp(undefined);
                      setNotice(t("account.factor.removed"));
                      await refresh();
                    });
                  }}
                >
                  {t("account.factor.remove")}
                </button>
              </li>
            ))}
          </ul>
        )}
        {wizard.kind === "none" && me.mfa.mode !== "off" && (
          <>
            <h3>{t("account.factor.add")}</h3>
            <ul className="gd-methods" aria-label={t("enroll.choose")}>
              {me.mfa.allowedFactors.map((type) => (
                <li key={type}>
                  <button
                    type="button"
                    className="gd-button gd-button--secondary"
                    disabled={busy}
                    onClick={() => {
                      beginAdd(type);
                    }}
                  >
                    {t(ADD_LABEL[type])}
                  </button>
                </li>
              ))}
            </ul>
          </>
        )}
        {wizard.kind === "totp" && (
          <div>
            <p>{t("enroll.totp.scan")}</p>
            <QrCode value={wizard.setup.otpauthUri} label={t("enroll.totp.qr")} />
            <p className="gd-hint">
              {t("enroll.totp.manual")} <code>{wizard.setup.secret}</code>
            </p>
            <p>{t("enroll.totp.confirm")}</p>
            <CodeForm
              label={t("mfa.code")}
              hint={t("mfa.code.hint")}
              submitLabel={t("enroll.confirm")}
              busyLabel={t("enroll.confirming")}
              numeric
              busy={busy}
              onSubmit={(code) => {
                void run(async () => {
                  await enrolled(await api.confirm("totp", wizard.setup.factorId, code));
                });
              }}
            />
            {back}
          </div>
        )}
        {wizard.kind === "otp" && wizard.factorId === undefined && (
          <form
            onSubmit={(e) => {
              sendOtp(e, wizard.type);
            }}
            noValidate
            aria-busy={busy}
          >
            {wizard.type === "sms" && (
              <Field
                label={t("enroll.phone")}
                name="phone"
                type="tel"
                autoComplete="tel"
                required
              />
            )}
            <button className="gd-button" type="submit" disabled={busy}>
              {t("enroll.otp.send")}
            </button>
            {back}
          </form>
        )}
        {wizard.kind === "otp" && wizard.factorId !== undefined && (
          <div>
            <p>{t("enroll.otp.sent", { destination: wizard.destination ?? "" })}</p>
            <CodeForm
              label={t("mfa.code")}
              hint={t("mfa.code.hint")}
              submitLabel={t("enroll.confirm")}
              busyLabel={t("enroll.confirming")}
              numeric
              busy={busy}
              onSubmit={(code) => {
                const factorId = wizard.factorId;
                if (factorId === undefined) return;
                void run(async () => {
                  await enrolled(await api.confirm("otp", factorId, code));
                });
              }}
            />
            {back}
          </div>
        )}
        {wizard.kind === "passkey" && (
          <form onSubmit={addPasskey} aria-busy={busy}>
            <p>
              {browserSupportsWebAuthn()
                ? t("enroll.webauthn.intro")
                : t("mfa.webauthn.unsupported")}
            </p>
            <Field label={t("enroll.webauthn.label")} name="label" type="text" maxLength={50} />
            <button
              className="gd-button"
              type="submit"
              disabled={busy || !browserSupportsWebAuthn()}
            >
              {t("enroll.webauthn.start")}
            </button>
            {back}
          </form>
        )}
      </section>

      <section aria-labelledby="account-recovery">
        <h2 id="account-recovery">{t("account.recovery")}</h2>
        <p>{t("account.recovery.remaining", { count: String(me.mfa.recoveryRemaining) })}</p>
        <button
          type="button"
          className="gd-button gd-button--secondary"
          disabled={busy || usable.length === 0}
          onClick={() => {
            void run(async () => {
              setCodes(await api.regenerateRecovery());
              setStepUp(undefined);
              await refresh();
            });
          }}
        >
          {t("account.recovery.regenerate")}
        </button>
      </section>

      <section aria-labelledby="account-sessions">
        <h2 id="account-sessions">{t("account.sessions")}</h2>
        <ul className="gd-list" aria-label={t("account.sessions")}>
          {visibleSessions.map((s) => (
            <li key={s.id}>
              <span>
                {s.client ?? t("account.session.unknown")}
                {s.current && ` · ${t("account.session.current")}`}
                {` · ${when(s.lastSeenAt, lang)}`}
              </span>
              <button
                type="button"
                className="gd-button gd-button--secondary"
                disabled={busy}
                onClick={() => {
                  void run(async () => {
                    await api.revokeSession(s.id);
                    if (s.current) {
                      go("/logout"); // revocar la sesión actual es cerrar sesión
                      return;
                    }
                    setRevoked((prev) => new Set(prev).add(s.id));
                    setNotice(t("account.session.revoked"));
                    await refresh();
                  });
                }}
              >
                {t("account.session.revoke")}
              </button>
            </li>
          ))}
        </ul>
        {visibleSessions.length > 1 && (
          <button
            type="button"
            className="gd-button gd-button--secondary"
            disabled={busy}
            onClick={() => {
              void run(async () => {
                await api.revokeOthers();
                // al instante: todas menos la actual salen de la lista, sin esperar la relectura
                setRevoked((prev) => {
                  const next = new Set(prev);
                  for (const other of visibleSessions) if (!other.current) next.add(other.id);
                  return next;
                });
                setNotice(t("account.session.revoked"));
                await refresh();
              });
            }}
          >
            {t("account.session.revokeOthers")}
          </button>
        )}
      </section>

      {me.hasPassword && (
        <section aria-labelledby="account-password">
          <h2 id="account-password">{t("account.password")}</h2>
          <form onSubmit={changePassword} noValidate aria-busy={busy}>
            <Field
              label={t("account.password.current")}
              name="current"
              type="password"
              autoComplete="current-password"
              required
            />
            <Field
              label={t("reset.new.password")}
              name="next"
              type="password"
              autoComplete="new-password"
              required
              error={passwordErrors.length > 0 ? passwordErrors.join(" ") : undefined}
            />
            <p className="gd-hint">{t("password.hint")}</p>
            <button className="gd-button" type="submit" disabled={busy}>
              {t("reset.new.submit")}
            </button>
          </form>
        </section>
      )}

      <div className="gd-account-logout">
        <button
          type="button"
          className="gd-button gd-button--secondary"
          disabled={busy}
          onClick={() => {
            void run(async () => {
              await api.logout();
              go("/logout");
            });
          }}
        >
          {t("account.logout")}
        </button>
      </div>
    </Layout>
  );
}
