// Preferencia de idioma del panel. Es lo ÚNICO que la consola guarda en el almacenamiento del
// navegador (nunca tokens ni datos de sesión); por eso vive aislado aquí y la guarda estática lo
// exceptúa explícitamente. Los fallos de acceso (modo privado, cuota) se ignoran.
export const LANG_STORAGE_KEY = "gd-admin-lang";

export function readStoredLang(): string | null {
  try {
    return window.localStorage.getItem(LANG_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function writeStoredLang(lang: string): void {
  try {
    window.localStorage.setItem(LANG_STORAGE_KEY, lang);
  } catch {
    // sin almacenamiento: el idioma vale solo para esta carga
  }
}
