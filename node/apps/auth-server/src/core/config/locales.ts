// Idiomas de las notificaciones. Vive en core para que la config y las plantillas compartan la
// misma lista (capas: modules -> core). Agregar un idioma: sumarlo acá y su texto en las plantillas.
export const LOCALES = ["es", "en", "pt"] as const;
export type Locale = (typeof LOCALES)[number];
