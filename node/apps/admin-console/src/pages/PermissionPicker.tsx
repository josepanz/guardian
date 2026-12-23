// Selector de permisos de un rol: lista del catálogo global (`GET /v1/admin/permissions`) con casillas,
// agrupada por recurso y con filtro, en vez de escribir las claves a mano. El catálogo usa comodines
// (`users:*` cubre todas las acciones del recurso), por eso elegir de la lista evita pedir un permiso
// inexistente. Si no hay permiso `permissions:read` o el catálogo no carga, cae al cuadro de texto de
// siempre. En ambos casos el campo se llama `permissions` (`splitPermissionFields` lee los dos).
// Todo texto del servidor se muestra como texto.
import { useEffect, useId, useMemo, useState } from "react";
import { query } from "../api/http";
import { permission, type Permission } from "../api/models";
import { page } from "../api/parse";
import { Check } from "../components/ui";
import { InfoTip } from "../components/InfoTip";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";

/** Claves de permisos de un formulario: casillas (una clave por valor) o cuadro de texto (varias). */
export function splitPermissionFields(values: readonly FormDataEntryValue[]): string[] {
  return values
    .filter((v): v is string => typeof v === "string")
    .flatMap((v) => v.split(/[\s,]+/))
    .map((k) => k.trim())
    .filter((k) => k !== "");
}

const MAX_PAGES = 10;

type Catalog =
  | { readonly state: "loading" }
  | { readonly state: "failed" }
  | { readonly state: "ready"; readonly items: readonly Permission[] };

function useCatalog(): Catalog {
  const { api, can } = useSession();
  const allowed = can("permissions:read");
  const [catalog, setCatalog] = useState<Catalog>({ state: allowed ? "loading" : "failed" });
  useEffect(() => {
    if (!allowed) return;
    const live = { cancelled: false };
    void (async () => {
      try {
        const all: Permission[] = [];
        let cursor: string | undefined;
        for (let i = 0; i < MAX_PAGES; i += 1) {
          const p = await api.get(
            `/v1/admin/permissions${query({ limit: "100", cursor })}`,
            page(permission),
          );
          all.push(...p.items);
          if (p.nextCursor === null) break;
          cursor = p.nextCursor;
        }
        if (!live.cancelled) setCatalog({ state: "ready", items: all });
      } catch {
        if (!live.cancelled) setCatalog({ state: "failed" });
      }
    })();
    return () => {
      live.cancelled = true;
    };
  }, [api, allowed]);
  return catalog;
}

const resourceOf = (key: string): string => key.split(":")[0] ?? key;

export function PermissionPicker(props: {
  /** Texto de la etiqueta del campo de respaldo (cuadro de texto). */
  readonly fallbackLabel: string;
  /** Título del selector de casillas. */
  readonly legend: string;
  /** Claves seleccionadas al montar (el formulario se remonta con `key` al cambiar de rol). */
  readonly selected: readonly string[];
  readonly help?: string;
  readonly fallbackId: string;
  readonly rows?: number;
  readonly placeholder?: string;
}) {
  const { t } = useI18n();
  const catalog = useCatalog();
  const [chosen, setChosen] = useState<ReadonlySet<string>>(() => new Set(props.selected));
  const [filter, setFilter] = useState("");
  const filterId = useId();
  const needle = filter.trim().toLowerCase();

  const groups = useMemo(() => {
    if (catalog.state !== "ready") return undefined;
    const known = new Set(catalog.items.map((p) => p.key));
    const extras = [...chosen].filter((k) => !known.has(k)).sort();
    const byResource = new Map<string, Permission[]>();
    for (const p of [...catalog.items].sort((a, b) => a.key.localeCompare(b.key))) {
      const r = resourceOf(p.key);
      byResource.set(r, [...(byResource.get(r) ?? []), p]);
    }
    return { byResource: [...byResource.entries()], extras };
  }, [catalog, chosen]);

  if (catalog.state === "loading") {
    return (
      <p role="status" className="gd-hint">
        {t("roles.picker.loading")}
      </p>
    );
  }
  if (groups === undefined) {
    return (
      <div className="gd-field">
        <div className="gd-label-row">
          <label htmlFor={props.fallbackId}>{props.fallbackLabel}</label>
          {props.help !== undefined && <InfoTip label={props.fallbackLabel} text={props.help} />}
        </div>
        <textarea
          className="gd-input"
          id={props.fallbackId}
          name="permissions"
          rows={props.rows ?? 4}
          placeholder={props.placeholder}
          defaultValue={props.selected.join("\n")}
        />
        <p className="gd-hint">{t("roles.picker.fallback")}</p>
      </div>
    );
  }

  const toggle = (key: string, on: boolean): void => {
    setChosen((prev) => {
      const next = new Set(prev);
      if (on) next.add(key);
      else next.delete(key);
      return next;
    });
  };
  const matches = (key: string, description: string | null): boolean =>
    needle === "" ||
    key.toLowerCase().includes(needle) ||
    (description ?? "").toLowerCase().includes(needle);
  const label = (p: Permission): string =>
    `${p.key}${p.key.endsWith(":*") ? ` — ${t("roles.picker.wildcard")}` : ""}${p.description === null || p.description === "" ? "" : ` · ${p.description}`}`;
  const visible = groups.byResource.some(([, items]) =>
    items.some((p) => matches(p.key, p.description)),
  );

  return (
    <fieldset className="gd-fieldset gd-perm-picker">
      <legend>{props.legend}</legend>
      <div className="gd-label-row">
        <label htmlFor={filterId}>{t("roles.picker.filter")}</label>
        {props.help !== undefined && <InfoTip label={props.legend} text={props.help} />}
      </div>
      <input
        className="gd-input"
        id={filterId}
        type="search"
        value={filter}
        onChange={(e) => {
          setFilter(e.target.value);
        }}
        autoComplete="off"
      />
      <p className="gd-hint" role="status">
        {t("roles.picker.selected", { count: chosen.size })}
        {!visible && ` · ${t("roles.picker.empty")}`}
      </p>
      <div className="gd-perm-picker__list">
        {groups.byResource.map(([resource, items]) => (
          // El grupo se oculta con `hidden`, pero sus casillas siguen en el formulario.
          <div
            key={resource}
            role="group"
            aria-label={resource}
            hidden={!items.some((p) => matches(p.key, p.description))}
          >
            <p className="gd-perm-picker__group">{resource}</p>
            {items.map((p) => (
              <div key={p.id} hidden={!matches(p.key, p.description)}>
                <Check
                  label={label(p)}
                  name="permissions"
                  value={p.key}
                  checked={chosen.has(p.key)}
                  onChange={(e) => {
                    toggle(p.key, e.target.checked);
                  }}
                />
              </div>
            ))}
          </div>
        ))}
        {groups.extras.length > 0 && (
          <div role="group" aria-label={t("roles.picker.extra")}>
            <p className="gd-perm-picker__group">{t("roles.picker.extra")}</p>
            {groups.extras.map((key) => (
              <Check
                key={key}
                label={key}
                name="permissions"
                value={key}
                checked
                onChange={(e) => {
                  toggle(key, e.target.checked);
                }}
              />
            ))}
          </div>
        )}
      </div>
    </fieldset>
  );
}
