// Loader común de vectores: lee `spec/vectors/*.json` del repo (no se copian al test) y ejecuta
// TODO vector, positivo y negativo. Un vector con una operación sin handler hace fallar la suite.
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { KeyRing, type VersionState } from "../../src/gkd.js";
import { fromHex } from "../../src/bytes.js";

export type Rec = Record<string, unknown>;

const VECTORS_DIR = resolve(dirname(fileURLToPath(import.meta.url)), "../../../../../spec/vectors");

export interface Vector {
  readonly id: string;
  readonly operation: string;
  readonly description: string;
  readonly inputs: Rec;
  readonly expected: Rec;
}

export function rec(x: unknown): Rec {
  if (typeof x !== "object" || x === null || Array.isArray(x))
    throw new Error("se esperaba objeto");
  return x as Rec;
}
export function str(x: unknown): string {
  if (typeof x !== "string") throw new Error("se esperaba string");
  return x;
}
export function num(x: unknown): number {
  if (typeof x !== "number") throw new Error("se esperaba number");
  return x;
}
export function arr(x: unknown): unknown[] {
  if (!Array.isArray(x)) throw new Error("se esperaba arreglo");
  return x;
}
export function bool(x: unknown): boolean {
  if (typeof x !== "boolean") throw new Error("se esperaba boolean");
  return x;
}
export function hex(x: unknown): Buffer {
  return fromHex(str(x));
}
export function optStr(x: unknown): string | undefined {
  return x === undefined || x === null ? undefined : str(x);
}
export function optNum(x: unknown): number | undefined {
  return x === undefined || x === null ? undefined : num(x);
}
export function toHexStr(b: Uint8Array): string {
  return Buffer.from(b).toString("hex");
}

export function loadVectors(file: string): { algorithm: string; vectors: Vector[] } {
  const raw = rec(JSON.parse(readFileSync(resolve(VECTORS_DIR, file), "utf8")));
  const vectors = arr(raw["vectors"]).map((v): Vector => {
    const r = rec(v);
    return {
      id: str(r["id"]),
      operation: str(r["operation"]),
      description: str(r["description"]),
      inputs: rec(r["inputs"]),
      expected: rec(r["expected"]),
    };
  });
  return { algorithm: str(raw["algorithm"]), vectors };
}

export type Handler = (inputs: Rec) => unknown | Promise<unknown>;

/** `{ results: [...] }` de las operaciones `*-sequence`: acepta o rechaza con código. */
export async function settle(fn: () => unknown): Promise<Rec> {
  try {
    await fn();
    return { accepted: true };
  } catch (e) {
    if (e instanceof Error && "code" in e && typeof e.code === "string") return { error: e.code };
    throw e;
  }
}

export function keyRingFor(rootHex: string, versions: unknown): KeyRing {
  const states: Record<string, VersionState> = {};
  for (const [v, st] of Object.entries(rec(versions))) states[v] = str(st) as VersionState;
  return KeyRing.fromRootHex(rootHex, states);
}

/** Registra un `it` por vector y verifica que no quede ninguna operación sin handler. */
export function runVectors(file: string, handlers: Record<string, Handler>): void {
  const { vectors } = loadVectors(file);
  describe(`${file} (${vectors.length} vectores)`, () => {
    it("tiene handler para cada operación", () => {
      const missing = [...new Set(vectors.map((v) => v.operation))].filter(
        (op) => !Object.hasOwn(handlers, op),
      );
      expect(missing).toEqual([]);
    });
    for (const v of vectors) {
      it(`${v.id} ${v.operation}: ${v.description}`, async () => {
        const handler = handlers[v.operation];
        if (handler === undefined) throw new Error(`sin handler: ${v.operation}`);
        const code = v.expected["error"];
        if (typeof code === "string") {
          await expect(Promise.resolve().then(() => handler(v.inputs))).rejects.toMatchObject({
            code,
          });
        } else {
          expect(await handler(v.inputs)).toEqual(v.expected);
        }
      });
    }
  });
}
