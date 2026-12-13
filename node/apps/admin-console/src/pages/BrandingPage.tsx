// Branding de tenant (login-ui, widget de captcha, email y SMS) y de plataforma (la propia consola),
// con vista previa en vivo. El editor produce el documento completo que reemplaza al anterior (PUT);
// el servidor valida cada token (contraste AA, https, rangos, allowlist de fuentes) y responde 422
// con razones cerradas, que se muestran tal cual. La vista previa aplica el borrador con el mismo
// `applyBranding` que usan las apps (variables CSS por CSSOM, sin estilos en línea). Los textos de
// notificación los escapa SIEMPRE el servidor al usarlos; los códigos y enlaces nunca vienen del tenant.
import { applyBranding, parseBrandingTokens } from "@josepanz/guardian-react";
import { useEffect, useRef, useState } from "react";
import { record } from "../api/parse";
import { ApiError, tenantPath } from "../api/http";
import { useBranding } from "../branding/BrandingBoundary";
import {
  PLATFORM_SCREEN_IDS,
  SCREEN_CATALOG_VERSION,
  TENANT_SCREEN_IDS,
} from "../branding/catalog";
import {
  DEFAULT_DARK,
  DEFAULT_LIGHT,
  EMPTY_DRAFT,
  EMPTY_TOKENS,
  LANGS,
  NOTIFICATION_KEYS,
  PALETTE_KEYS,
  TEXT_KEYS,
  contrastWarnings,
  docToDraft,
  draftToDoc,
  type BrandingDraft,
  type PaletteDraft,
  type TextsDraft,
  type TokensDraft,
} from "../branding/draft";
import { ActionStatus, Alert, Check, Field, Section, Select } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useI18n } from "../i18n/I18nProvider";
import type { Translate } from "../i18n";
import { useSession } from "../state/session";

/** URL de imagen segura para la vista previa: solo https, normalizada por el parser de URL. */
function safeHttpsUrl(raw: string): string | undefined {
  try {
    const url = new URL(raw);
    return url.protocol === "https:" ? url.href : undefined;
  } catch {
    return undefined;
  }
}

type Target = "tenant" | "platform";

interface Option {
  readonly value: string;
  readonly label: string;
}

const shadows = (t: Translate): readonly Option[] => [
  { value: "", label: t("branding.default") },
  { value: "none", label: t("branding.shadow.none") },
  { value: "sm", label: t("branding.shadow.sm") },
  { value: "md", label: t("branding.shadow.md") },
];
const buttonStyles = (t: Translate): readonly Option[] => [
  { value: "", label: t("branding.default") },
  { value: "solid", label: t("branding.button.solid") },
  { value: "outline", label: t("branding.button.outline") },
];
const logoPositions = (t: Translate): readonly Option[] => [
  { value: "", label: t("branding.default") },
  { value: "top", label: t("branding.logo.top") },
  { value: "left", label: t("branding.logo.left") },
];
const schemes = (t: Translate): readonly Option[] => [
  { value: "", label: t("branding.scheme.default") },
  { value: "auto", label: t("branding.scheme.auto") },
  { value: "light", label: t("branding.scheme.light") },
  { value: "dark", label: t("branding.scheme.dark") },
];

const paletteLabel = (t: Translate, key: string): string => {
  switch (key) {
    case "primary":
      return t("branding.palette.primary");
    case "accent":
      return t("branding.palette.accent");
    case "bg":
      return t("branding.palette.bg");
    case "surface":
      return t("branding.palette.surface");
    case "text":
      return t("branding.palette.text");
    case "muted":
      return t("branding.palette.muted");
    case "danger":
      return t("branding.palette.danger");
    default:
      return key;
  }
};

const textLabel = (t: Translate, key: string): string => {
  switch (key) {
    case "loginTitle":
      return t("branding.text.loginTitle");
    case "loginSubtitle":
      return t("branding.text.loginSubtitle");
    case "consentTitle":
      return t("branding.text.consentTitle");
    case "footer":
      return t("branding.text.footer");
    case "emailSubject":
      return t("branding.text.emailSubject");
    case "emailHeader":
      return t("branding.text.emailHeader");
    case "emailFooter":
      return t("branding.text.emailFooter");
    case "smsPrefix":
      return t("branding.text.smsPrefix");
    default:
      return key;
  }
};

function PaletteEditor(props: {
  readonly title: string;
  readonly value: PaletteDraft | undefined;
  readonly seed: PaletteDraft;
  readonly onChange: (next: PaletteDraft | undefined) => void;
}) {
  const { value, seed } = props;
  const { t } = useI18n();
  const warnings = contrastWarnings(value, t);
  return (
    <fieldset>
      <legend>{props.title}</legend>
      <Check
        label={t("branding.palette.define", { title: props.title.toLowerCase() })}
        checked={value !== undefined}
        onChange={(e) => {
          props.onChange(e.target.checked ? seed : undefined);
        }}
      />
      {value !== undefined && (
        <>
          {PALETTE_KEYS.map((key) => (
            <Field
              key={key}
              label={`${paletteLabel(t, key)} (${props.title.toLowerCase()})`}
              type="color"
              value={value[key]}
              onChange={(e) => {
                props.onChange({ ...value, [key]: e.target.value });
              }}
            />
          ))}
          {warnings.length > 0 && (
            <p role="status" className="gd-alert-inline">
              {t("branding.contrast.warning", { warnings: warnings.join("; ") })}
            </p>
          )}
        </>
      )}
    </fieldset>
  );
}

function TextsEditor(props: {
  readonly title: string;
  readonly keys: readonly string[];
  readonly label: (key: string) => string;
  readonly value: TextsDraft;
  readonly onChange: (next: TextsDraft) => void;
}) {
  return (
    <fieldset>
      <legend>{props.title}</legend>
      {LANGS.map((lang) =>
        props.keys.map((key) => (
          <Field
            key={`${lang}:${key}`}
            label={`${props.label(key)} (${lang})`}
            value={props.value[lang]?.[key] ?? ""}
            maxLength={300}
            onChange={(e) => {
              props.onChange({
                ...props.value,
                [lang]: { ...(props.value[lang] ?? {}), [key]: e.target.value },
              });
            }}
          />
        )),
      )}
    </fieldset>
  );
}

function TokenFields(props: {
  readonly prefix: string;
  readonly value: TokensDraft;
  readonly onChange: (next: TokensDraft) => void;
}) {
  const { value, onChange } = props;
  const { t } = useI18n();
  const set = <K extends keyof TokensDraft>(key: K, v: TokensDraft[K]): void => {
    onChange({ ...value, [key]: v });
  };
  return (
    <>
      <Field
        label={`${t("branding.logoUrl")} ${props.prefix}`}
        value={value.logoUrl}
        maxLength={500}
        onChange={(e) => {
          set("logoUrl", e.target.value);
        }}
      />
      <Field
        label={`${t("branding.radius")} ${props.prefix}`}
        type="number"
        min={0}
        max={24}
        step={1}
        value={value.radius}
        onChange={(e) => {
          set("radius", e.target.value);
        }}
      />
      <Field
        label={`${t("branding.spacing")} ${props.prefix}`}
        type="number"
        min={0.75}
        max={1.5}
        step={0.05}
        value={value.spacing}
        onChange={(e) => {
          set("spacing", e.target.value);
        }}
      />
      <Select
        label={`${t("branding.shadow")} ${props.prefix}`}
        options={shadows(t)}
        value={value.shadow}
        onChange={(e) => {
          set("shadow", e.target.value);
        }}
      />
      <Select
        label={`${t("branding.buttonStyle")} ${props.prefix}`}
        options={buttonStyles(t)}
        value={value.buttonStyle}
        onChange={(e) => {
          set("buttonStyle", e.target.value);
        }}
      />
      <Select
        label={`${t("branding.logoPosition")} ${props.prefix}`}
        options={logoPositions(t)}
        value={value.logoPosition}
        onChange={(e) => {
          set("logoPosition", e.target.value);
        }}
      />
      <PaletteEditor
        title={`${t("branding.palette.light")} ${props.prefix}`.trim()}
        value={value.light}
        seed={DEFAULT_LIGHT}
        onChange={(p) => {
          set("light", p);
        }}
      />
      <PaletteEditor
        title={`${t("branding.palette.dark")} ${props.prefix}`.trim()}
        value={value.dark}
        seed={DEFAULT_DARK}
        onChange={(p) => {
          set("dark", p);
        }}
      />
      <TextsEditor
        title={`${t("branding.texts")} ${props.prefix}`.trim()}
        keys={TEXT_KEYS}
        label={(k) => textLabel(t, k)}
        value={value.texts}
        onChange={(t) => {
          set("texts", t);
        }}
      />
    </>
  );
}

/** Vista previa en vivo: aplica el borrador (mezclado por pantalla) sobre una maqueta. */
function Preview(props: {
  readonly draft: BrandingDraft;
  readonly screen: string;
  readonly scheme: string;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const { t } = useI18n();
  const { draft, screen, scheme } = props;
  useEffect(() => {
    if (ref.current === null) return;
    const doc = { ...draftToDoc(draft), ...(scheme === "" ? {} : { colorScheme: scheme }) };
    applyBranding(ref.current, parseBrandingTokens(doc), {
      ...(screen === "" ? {} : { screen }),
      links: false,
      prefersDark: false,
    });
  }, [draft, screen, scheme]);
  const own = screen === "" ? "" : (draft.screens[screen]?.logoUrl ?? "");
  const logo = safeHttpsUrl(own === "" ? draft.logoUrl : own);
  return (
    <div
      ref={ref}
      className="gd-preview"
      data-gd-screen="preview"
      aria-label={t("branding.preview")}
    >
      <div className="gd-card">
        {logo !== undefined && (
          <img className="gd-logo" src={logo} alt={t("branding.preview.logoAlt")} />
        )}
        <h2 className="gd-title">{t("branding.preview.title")}</h2>
        <p>{t("branding.preview.body")}</p>
        <div className="gd-field">
          <label htmlFor="preview-input">{t("branding.preview.field")}</label>
          <input
            id="preview-input"
            className="gd-input"
            defaultValue={t("branding.preview.fieldValue")}
            readOnly
          />
        </div>
        <p className="gd-alert" role="note">
          {t("branding.preview.error")}
        </p>
        <div className="gd-actions">
          <button type="button" className="gd-button" tabIndex={-1}>
            {t("branding.preview.primary")}
          </button>
          <button type="button" className="gd-button gd-button--secondary" tabIndex={-1}>
            {t("branding.preview.secondary")}
          </button>
        </div>
      </div>
    </div>
  );
}

function Editor(props: { readonly target: Target }) {
  const { api, can, tenantId } = useSession();
  const { reload } = useBranding();
  const { t } = useI18n();
  const { target } = props;
  const [draft, setDraft] = useState<BrandingDraft>(EMPTY_DRAFT);
  const [loaded, setLoaded] = useState(false);
  const [loadError, setLoadError] = useState<string | undefined>(undefined);
  const [screen, setScreen] = useState("");
  const [previewScheme, setPreviewScheme] = useState("");
  const save = useAction();
  const { describe } = useSession();
  const catalog = target === "tenant" ? TENANT_SCREEN_IDS : PLATFORM_SCREEN_IDS;
  const canWrite = can(target === "tenant" ? "branding:update" : "platform-settings:update");

  useEffect(() => {
    let cancelled = false;
    // El editor carga el documento GUARDADO (GET administrativo, también en la plataforma).
    const path =
      target === "tenant" ? tenantPath(tenantId, "/branding") : "/v1/admin/platform/branding";
    api
      .request("GET", path)
      .then((res) => {
        if (cancelled) return;
        setDraft(docToDraft(res.body));
        setLoaded(true);
      })
      .catch((e: unknown) => {
        if (!cancelled) setLoadError(describe(e));
      });
    return () => {
      cancelled = true;
    };
  }, [api, target, tenantId, describe]);

  const set = <K extends keyof BrandingDraft>(key: K, v: BrandingDraft[K]): void => {
    setDraft((d) => ({ ...d, [key]: v }));
  };

  async function submit(): Promise<void> {
    await save.run(async () => {
      const path =
        target === "tenant" ? tenantPath(tenantId, "/branding") : "/v1/admin/platform/branding";
      const res = await api.put(path, draftToDoc(draft));
      if (record(res.body) === undefined) throw new ApiError(502);
      setDraft(docToDraft(res.body));
      if (target === "platform") reload();
    }, t("branding.saved"));
  }

  const override = screen === "" ? undefined : (draft.screens[screen] ?? EMPTY_TOKENS);
  return (
    <>
      <Alert message={loadError} />
      {loaded && (
        <div className="gd-branding">
          <div>
            <Section title={t("branding.globalTokens")}>
              <p className="gd-hint">
                {t("branding.catalogHint", { version: String(SCREEN_CATALOG_VERSION) })}
              </p>
              <Select
                label={t("branding.colorScheme")}
                options={schemes(t)}
                value={draft.colorScheme}
                onChange={(e) => {
                  set("colorScheme", e.target.value);
                }}
              />
              <Field
                label={t("branding.faviconUrl")}
                value={draft.faviconUrl}
                maxLength={500}
                onChange={(e) => {
                  set("faviconUrl", e.target.value);
                }}
              />
              <Field
                label={t("branding.fontFamily")}
                value={draft.fontFamily}
                maxLength={120}
                hint={t("branding.fontFamilyHint")}
                onChange={(e) => {
                  set("fontFamily", e.target.value);
                }}
              />
              <Field
                label={t("branding.fontCssUrl")}
                value={draft.fontCssUrl}
                maxLength={500}
                hint={t("branding.fontCssUrlHint")}
                onChange={(e) => {
                  set("fontCssUrl", e.target.value);
                }}
              />
              <TokenFields
                prefix=""
                value={draft}
                onChange={(tokens) => {
                  setDraft((d) => ({ ...d, ...tokens }));
                }}
              />
              {target === "tenant" && (
                <TextsEditor
                  title={t("branding.notificationTexts")}
                  keys={NOTIFICATION_KEYS}
                  label={(k) => textLabel(t, k)}
                  value={draft.notificationTexts}
                  onChange={(texts) => {
                    set("notificationTexts", texts);
                  }}
                />
              )}
            </Section>
            <Section title={t("branding.screenOverride")}>
              <Select
                label={t("branding.screenPick")}
                options={[
                  { value: "", label: t("branding.none") },
                  ...catalog.map((id) => ({
                    value: id,
                    label: `${id}${draft.screens[id] === undefined ? "" : ` ${t("branding.withOverride")}`}`,
                  })),
                ]}
                value={screen}
                onChange={(e) => {
                  setScreen(e.target.value);
                }}
              />
              {override !== undefined && (
                <>
                  <TokenFields
                    key={screen}
                    prefix={t("branding.ofScreen", { screen })}
                    value={override}
                    onChange={(tokens) => {
                      setDraft((d) => ({ ...d, screens: { ...d.screens, [screen]: tokens } }));
                    }}
                  />
                  <button
                    type="button"
                    className="gd-button gd-button--secondary"
                    onClick={() => {
                      setDraft((d) => {
                        const rest = Object.fromEntries(
                          Object.entries(d.screens).filter(([id]) => id !== screen),
                        );
                        return { ...d, screens: rest };
                      });
                    }}
                  >
                    {t("branding.removeOverride", { screen })}
                  </button>
                </>
              )}
            </Section>
            <ActionStatus action={save} />
            {canWrite && (
              <button
                type="button"
                className="gd-button"
                disabled={save.busy}
                onClick={() => {
                  void submit();
                }}
              >
                {t("branding.save")}
              </button>
            )}
          </div>
          <Section title={t("branding.preview")}>
            <Select
              label={t("branding.previewScheme")}
              options={[
                { value: "", label: t("branding.scheme.configured") },
                { value: "light", label: t("branding.scheme.light") },
                { value: "dark", label: t("branding.scheme.dark") },
              ]}
              value={previewScheme}
              onChange={(e) => {
                setPreviewScheme(e.target.value);
              }}
            />
            <Preview draft={draft} screen={screen} scheme={previewScheme} />
          </Section>
        </div>
      )}
    </>
  );
}

export function BrandingPage() {
  const { can } = useSession();
  const { t } = useI18n();
  const [target, setTarget] = useState<Target>("tenant");
  const platform = can("platform-settings:read");
  return (
    <>
      {platform && (
        <Select
          label={t("branding.target")}
          options={[
            { value: "tenant", label: t("branding.target.tenant") },
            { value: "platform", label: t("branding.target.platform") },
          ]}
          value={target}
          onChange={(e) => {
            setTarget(e.target.value === "platform" ? "platform" : "tenant");
          }}
        />
      )}
      <Editor key={target} target={platform ? target : "tenant"} />
    </>
  );
}
