// Memoria de "ya viste este tutorial". Es lo ÚNICO, junto con el idioma (`i18n/storage.ts`), que la
// consola guarda en el almacenamiento del navegador, y por eso vive aislado acá y la guarda estática
// lo exceptúa explícitamente. Reglas: clave VERSIONADA (subir la versión vuelve a mostrar los
// tutoriales), solo flags booleanos `{ "<id del tour>": true }` — nunca tokens, datos de sesión ni
// de usuarios — y lo leído se valida (lo ajeno o corrupto se ignora). Los fallos de acceso (modo
// privado, cuota) se ignoran: el tutorial simplemente se vuelve a ofrecer.
export const TOUR_STORAGE_KEY = "gd-admin-tours:v1";

const ID = /^[a-z][a-z0-9-]{0,39}$/;

function read(): Record<string, true> {
  try {
    const raw = window.localStorage.getItem(TOUR_STORAGE_KEY);
    if (raw === null) return {};
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return {};
    const flags: Record<string, true> = {};
    for (const [id, value] of Object.entries(parsed)) {
      if (ID.test(id) && value === true) flags[id] = true;
    }
    return flags;
  } catch {
    return {};
  }
}

export function hasSeenTour(id: string): boolean {
  return read()[id] === true;
}

export function markTourSeen(id: string): void {
  if (!ID.test(id)) return;
  try {
    window.localStorage.setItem(TOUR_STORAGE_KEY, JSON.stringify({ ...read(), [id]: true }));
  } catch {
    // sin almacenamiento: el tutorial se ofrece de nuevo en la próxima carga
  }
}
