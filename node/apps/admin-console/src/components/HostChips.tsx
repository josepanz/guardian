// Hostnames como fichas: se agregan con Enter, coma o el botón, se validan al vuelo (la misma regla
// que el servidor, que igual vuelve a validar) y se quitan de a uno. Lo que quede escrito sin
// agregar también se envía: no se pierde al guardar.
import { useId, useState } from "react";
import { useI18n } from "../i18n/I18nProvider";
import { InfoTip } from "./InfoTip";

const LABEL = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
const HOST_PATTERN = new RegExp(`^(?:\\*\\.)?${LABEL}(?:\\.${LABEL})*$`);

/** `app.example.com` o `*.example.com` (el comodín exige al menos dos etiquetas debajo). */
export function isHostPattern(raw: string): boolean {
  const host = raw.trim().toLowerCase();
  if (host.length === 0 || host.length > 253 || !HOST_PATTERN.test(host)) return false;
  return !host.startsWith("*.") || host.slice(2).includes(".");
}

export const splitHosts = (text: string): string[] => text.split(/[\s,]+/).filter((h) => h !== "");

export function HostChips(props: {
  readonly label: string;
  readonly help?: string | undefined;
  readonly values: readonly string[];
  readonly draft: string;
  readonly onValues: (values: readonly string[]) => void;
  readonly onDraft: (draft: string) => void;
}) {
  const { t } = useI18n();
  const id = useId();
  const [invalid, setInvalid] = useState<string | undefined>(undefined);

  function commit(text: string): void {
    const found = splitHosts(text.toLowerCase());
    const bad = found.filter((h) => !isHostPattern(h));
    const good = found.filter(isHostPattern);
    if (good.length > 0) props.onValues([...new Set([...props.values, ...good])]);
    props.onDraft(bad.join(" "));
    setInvalid(bad[0]);
  }

  return (
    <div className="gd-field gd-field--wide">
      <div className="gd-label-row">
        <label htmlFor={id}>{props.label}</label>
        {props.help !== undefined && <InfoTip label={props.label} text={props.help} />}
      </div>
      {props.values.length > 0 && (
        <ul className="gd-chips" aria-label={t("captcha.hosts.list")}>
          {props.values.map((h) => (
            <li key={h} className="gd-chip">
              <span>{h}</span>
              <button
                type="button"
                className="gd-chip-remove"
                aria-label={t("captcha.hosts.remove", { host: h })}
                onClick={() => {
                  props.onValues(props.values.filter((x) => x !== h));
                }}
              >
                <span aria-hidden="true">×</span>
              </button>
            </li>
          ))}
        </ul>
      )}
      <div className="gd-input-row">
        <input
          id={id}
          className="gd-input"
          value={props.draft}
          placeholder="app.example.com"
          autoComplete="off"
          spellCheck={false}
          aria-invalid={invalid !== undefined}
          aria-describedby={`${id}-hint`}
          onChange={(e) => {
            const value = e.target.value;
            setInvalid(undefined);
            if (value.includes(",")) commit(value);
            else props.onDraft(value);
          }}
          onKeyDown={(e) => {
            if (e.key !== "Enter" || props.draft.trim() === "") return;
            e.preventDefault();
            commit(props.draft);
          }}
        />
        <button
          type="button"
          className="gd-button gd-button--secondary"
          onClick={() => {
            commit(props.draft);
          }}
        >
          {t("captcha.hosts.add")}
        </button>
      </div>
      <span
        id={`${id}-hint`}
        className={invalid === undefined ? "gd-hint" : "gd-alert-inline"}
        aria-live="polite"
      >
        {invalid === undefined
          ? t("captcha.hosts.hint")
          : t("captcha.hosts.invalid", { host: invalid })}
      </span>
    </div>
  );
}
