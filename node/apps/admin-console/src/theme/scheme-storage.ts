// Preferencia de apariencia de la consola (`light`, `dark` o `system`). Junto con el idioma y los
// flags de tutorial es lo único que se guarda en el navegador; por eso vive aislado acá y la guarda
// estática lo exceptúa explícitamente. Los fallos de acceso (modo privado, cuota) se ignoran.
export const SCHEMES = ["system", "light", "dark"] as const;
export type SchemePreference = (typeof SCHEMES)[number];
export const SCHEME_STORAGE_KEY = "gd-admin-scheme";

export const isScheme = (v: unknown): v is SchemePreference =>
  (SCHEMES as readonly unknown[]).includes(v);

export function readStoredScheme(): SchemePreference {
  try {
    const value = window.localStorage.getItem(SCHEME_STORAGE_KEY);
    return isScheme(value) ? value : "system";
  } catch {
    return "system";
  }
}

export function writeStoredScheme(scheme: SchemePreference): void {
  try {
    window.localStorage.setItem(SCHEME_STORAGE_KEY, scheme);
  } catch {
    // sin almacenamiento: la preferencia vale solo para esta carga
  }
}
