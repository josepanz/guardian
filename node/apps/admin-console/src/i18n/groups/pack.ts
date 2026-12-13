// Contrato de un grupo de textos: `es` define las claves; `en` y `pt` deben tener exactamente las
// mismas (una clave faltante o sobrante es un error de typecheck).
export interface Pack<E extends Readonly<Record<string, string>>> {
  readonly es: E;
  readonly en: { readonly [K in keyof E]: string };
  readonly pt: { readonly [K in keyof E]: string };
}
