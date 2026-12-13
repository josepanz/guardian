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

const SHADOWS = [
  { value: "", label: "Por defecto" },
  { value: "none", label: "Ninguna" },
  { value: "sm", label: "Pequeña" },
  { value: "md", label: "Media" },
];
const BUTTON_STYLES = [
  { value: "", label: "Por defecto" },
  { value: "solid", label: "Sólido" },
  { value: "outline", label: "Contorno" },
];
const LOGO_POSITIONS = [
  { value: "", label: "Por defecto" },
  { value: "top", label: "Arriba" },
  { value: "left", label: "A la izquierda" },
];
const SCHEMES = [
  { value: "", label: "Por defecto (automático)" },
  { value: "auto", label: "Automático (sigue al sistema)" },
  { value: "light", label: "Claro" },
  { value: "dark", label: "Oscuro" },
];

const PALETTE_LABELS: Readonly<Record<string, string>> = {
  primary: "Primario",
  accent: "Acento",
  bg: "Fondo",
  surface: "Superficie",
  text: "Texto",
  muted: "Texto atenuado",
  danger: "Peligro",
};

function PaletteEditor(props: {
  readonly title: string;
  readonly value: PaletteDraft | undefined;
  readonly seed: PaletteDraft;
  readonly onChange: (next: PaletteDraft | undefined) => void;
}) {
  const { value, seed } = props;
  const warnings = contrastWarnings(value);
  return (
    <fieldset>
      <legend>{props.title}</legend>
      <Check
        label={`Definir ${props.title.toLowerCase()}`}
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
              label={`${PALETTE_LABELS[key] ?? key} (${props.title.toLowerCase()})`}
              type="color"
              value={value[key]}
              onChange={(e) => {
                props.onChange({ ...value, [key]: e.target.value });
              }}
            />
          ))}
          {warnings.length > 0 && (
            <p role="status" className="gd-alert-inline">
              Contraste insuficiente (AA pide 4.5:1): {warnings.join("; ")}. El servidor lo rechaza.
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
  readonly labels: Readonly<Record<string, string>>;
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
            label={`${props.labels[key] ?? key} (${lang})`}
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

const TEXT_LABELS: Readonly<Record<string, string>> = {
  loginTitle: "Título de login",
  loginSubtitle: "Subtítulo de login",
  consentTitle: "Título de consentimiento",
  footer: "Pie",
  emailSubject: "Asunto del email",
  emailHeader: "Encabezado del email",
  emailFooter: "Pie del email",
  smsPrefix: "Prefijo del SMS",
};

function TokenFields(props: {
  readonly prefix: string;
  readonly value: TokensDraft;
  readonly onChange: (next: TokensDraft) => void;
}) {
  const { value, onChange } = props;
  const set = <K extends keyof TokensDraft>(key: K, v: TokensDraft[K]): void => {
    onChange({ ...value, [key]: v });
  };
  return (
    <>
      <Field
        label={`URL del logo (https) ${props.prefix}`}
        value={value.logoUrl}
        maxLength={500}
        onChange={(e) => {
          set("logoUrl", e.target.value);
        }}
      />
      <Field
        label={`Radio de borde (0 a 24 px) ${props.prefix}`}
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
        label={`Espaciado (0.75 a 1.5) ${props.prefix}`}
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
        label={`Sombra ${props.prefix}`}
        options={SHADOWS}
        value={value.shadow}
        onChange={(e) => {
          set("shadow", e.target.value);
        }}
      />
      <Select
        label={`Estilo de botón ${props.prefix}`}
        options={BUTTON_STYLES}
        value={value.buttonStyle}
        onChange={(e) => {
          set("buttonStyle", e.target.value);
        }}
      />
      <Select
        label={`Posición del logo ${props.prefix}`}
        options={LOGO_POSITIONS}
        value={value.logoPosition}
        onChange={(e) => {
          set("logoPosition", e.target.value);
        }}
      />
      <PaletteEditor
        title={`Paleta clara ${props.prefix}`.trim()}
        value={value.light}
        seed={DEFAULT_LIGHT}
        onChange={(p) => {
          set("light", p);
        }}
      />
      <PaletteEditor
        title={`Paleta oscura ${props.prefix}`.trim()}
        value={value.dark}
        seed={DEFAULT_DARK}
        onChange={(p) => {
          set("dark", p);
        }}
      />
      <TextsEditor
        title={`Textos ${props.prefix}`.trim()}
        keys={TEXT_KEYS}
        labels={TEXT_LABELS}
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
    <div ref={ref} className="gd-preview" data-gd-screen="preview" aria-label="Vista previa">
      <div className="gd-card">
        {logo !== undefined && <img className="gd-logo" src={logo} alt="Logo de la vista previa" />}
        <h2 className="gd-title">Título de ejemplo</h2>
        <p>Así se verán los textos, los campos y los botones.</p>
        <div className="gd-field">
          <label htmlFor="preview-input">Campo de ejemplo</label>
          <input id="preview-input" className="gd-input" defaultValue="Texto" readOnly />
        </div>
        <p className="gd-alert" role="note">
          Mensaje de error de ejemplo
        </p>
        <div className="gd-actions">
          <button type="button" className="gd-button" tabIndex={-1}>
            Botón primario
          </button>
          <button type="button" className="gd-button gd-button--secondary" tabIndex={-1}>
            Botón secundario
          </button>
        </div>
      </div>
    </div>
  );
}

function Editor(props: { readonly target: Target }) {
  const { api, can, tenantId } = useSession();
  const { reload } = useBranding();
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
    }, "Branding guardado.");
  }

  const override = screen === "" ? undefined : (draft.screens[screen] ?? EMPTY_TOKENS);
  return (
    <>
      <Alert message={loadError} />
      {loaded && (
        <div className="gd-branding">
          <div>
            <Section title="Tokens globales">
              <p className="gd-hint">
                Catálogo de pantallas versión {String(SCREEN_CATALOG_VERSION)}. Lo que dejes vacío
                usa el valor por defecto. Contraste AA obligatorio en las paletas.
              </p>
              <Select
                label="Esquema de color"
                options={SCHEMES}
                value={draft.colorScheme}
                onChange={(e) => {
                  set("colorScheme", e.target.value);
                }}
              />
              <Field
                label="URL del favicon (https)"
                value={draft.faviconUrl}
                maxLength={500}
                onChange={(e) => {
                  set("faviconUrl", e.target.value);
                }}
              />
              <Field
                label="Familia de fuente"
                value={draft.fontFamily}
                maxLength={120}
                hint="Solo letras, números, espacios, comas, guion y guion bajo."
                onChange={(e) => {
                  set("fontFamily", e.target.value);
                }}
              />
              <Field
                label="URL de la hoja de la fuente (https)"
                value={draft.fontCssUrl}
                maxLength={500}
                hint="Su origen debe estar permitido por GUARDIAN_BRANDING_FONT_ORIGINS y por la CSP."
                onChange={(e) => {
                  set("fontCssUrl", e.target.value);
                }}
              />
              <TokenFields
                prefix=""
                value={draft}
                onChange={(t) => {
                  setDraft((d) => ({ ...d, ...t }));
                }}
              />
              {target === "tenant" && (
                <TextsEditor
                  title="Textos de notificación (se escapan siempre)"
                  keys={NOTIFICATION_KEYS}
                  labels={TEXT_LABELS}
                  value={draft.notificationTexts}
                  onChange={(t) => {
                    set("notificationTexts", t);
                  }}
                />
              )}
            </Section>
            <Section title="Override por pantalla">
              <Select
                label="Pantalla a personalizar"
                options={[
                  { value: "", label: "Ninguna" },
                  ...catalog.map((id) => ({
                    value: id,
                    label: `${id}${draft.screens[id] === undefined ? "" : " (con override)"}`,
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
                    prefix={`de ${screen}`}
                    value={override}
                    onChange={(t) => {
                      setDraft((d) => ({ ...d, screens: { ...d.screens, [screen]: t } }));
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
                    Quitar override de {screen}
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
                Guardar branding
              </button>
            )}
          </div>
          <Section title="Vista previa">
            <Select
              label="Esquema de la vista previa"
              options={[
                { value: "", label: "El configurado" },
                { value: "light", label: "Claro" },
                { value: "dark", label: "Oscuro" },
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
  const [target, setTarget] = useState<Target>("tenant");
  const platform = can("platform-settings:read");
  return (
    <>
      {platform && (
        <Select
          label="Branding de"
          options={[
            { value: "tenant", label: "Tenant (login y notificaciones)" },
            { value: "platform", label: "Plataforma (esta consola)" },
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
