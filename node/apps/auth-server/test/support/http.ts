// Helpers para leer el cuerpo de las respuestas de supertest (tipado `any`) con narrowing.
export type JsonObject = Record<string, unknown>;

/** Estrecha un valor desconocido a objeto JSON; si no lo es, el test falla con un mensaje claro. */
export function asObject(value: unknown): JsonObject {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("se esperaba un objeto JSON");
  }
  // Verificado arriba: es un objeto no nulo y no un arreglo.
  return value as JsonObject;
}

/** Cuerpo de la respuesta como objeto JSON. */
export function bodyOf(res: { readonly body: unknown }): JsonObject {
  return asObject(res.body);
}

/** Claves de una JWKS (`body.keys`) como arreglo de objetos. */
export function jwksKeysOf(res: { readonly body: unknown }): JsonObject[] {
  const keys = bodyOf(res).keys;
  if (!Array.isArray(keys)) throw new Error("se esperaba un arreglo `keys`");
  const list: unknown[] = keys;
  return list.map(asObject);
}
