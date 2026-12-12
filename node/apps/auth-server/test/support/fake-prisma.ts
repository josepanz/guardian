// Doble en memoria de PrismaService para tests sin base de datos. Implementa SOLO la superficie
// que usa el servidor en la oleada 4 (claves de firma, master keys, auditoría, $transaction y el
// advisory lock). Patrón: fake con la misma forma — los tests ejercitan el código real de los
// repositorios y servicios, no mocks por método.
import { randomUUID } from "node:crypto";
import type { PrismaService } from "../../src/core/prisma/prisma.service";

type Row = Record<string, unknown> & { id?: string };

function matches(row: Row, where: Record<string, unknown> | undefined): boolean {
  if (where === undefined) return true;
  for (const [key, cond] of Object.entries(where)) {
    if (key === "OR") {
      if (!(cond as Record<string, unknown>[]).some((w) => matches(row, w))) return false;
      continue;
    }
    const value = row[key];
    if (cond !== null && typeof cond === "object" && !(cond instanceof Date)) {
      const c = cond as { gt?: Date; gte?: number };
      if (c.gt !== undefined && !(value instanceof Date && value.getTime() > c.gt.getTime())) {
        return false;
      }
      if (c.gte !== undefined && !(typeof value === "number" && value >= c.gte)) return false;
    } else if (value !== cond) {
      return false;
    }
  }
  return true;
}

function sortRows(rows: Row[], orderBy: unknown): Row[] {
  const list = Array.isArray(orderBy) ? orderBy : orderBy === undefined ? [] : [orderBy];
  return [...rows].sort((a, b) => {
    for (const o of list as Record<string, "asc" | "desc">[]) {
      for (const [field, dir] of Object.entries(o)) {
        const x = a[field];
        const y = b[field];
        const cmp =
          x instanceof Date && y instanceof Date
            ? x.getTime() - y.getTime()
            : typeof x === "number" && typeof y === "number"
              ? x - y
              : String(x).localeCompare(String(y));
        if (cmp !== 0) return dir === "desc" ? -cmp : cmp;
      }
    }
    return 0;
  });
}

class Table {
  readonly rows: Row[] = [];
  constructor(
    private readonly uniques: readonly (readonly string[])[] = [],
    private readonly onCreate?: (row: Row) => void,
  ) {}

  findFirst(args?: { where?: Record<string, unknown>; orderBy?: unknown }): Promise<Row | null> {
    const found = sortRows(
      this.rows.filter((r) => matches(r, args?.where)),
      args?.orderBy,
    );
    return Promise.resolve(found[0] ?? null);
  }

  findMany(args?: {
    where?: Record<string, unknown>;
    orderBy?: unknown;
    take?: number;
  }): Promise<Row[]> {
    const found = sortRows(
      this.rows.filter((r) => matches(r, args?.where)),
      args?.orderBy,
    );
    return Promise.resolve(args?.take === undefined ? found : found.slice(0, args.take));
  }

  create(args: { data: Row }): Promise<Row> {
    for (const cols of this.uniques) {
      if (this.rows.some((r) => cols.every((c) => r[c] === args.data[c]))) {
        return Promise.reject(Object.assign(new Error("Unique constraint"), { code: "P2002" }));
      }
    }
    const now = new Date();
    const row: Row = {
      id: randomUUID(),
      retiredAt: null,
      verifyUntil: null,
      createdAt: now,
      updatedAt: now,
      ...args.data,
    };
    this.rows.push(row);
    this.onCreate?.(row);
    return Promise.resolve(row);
  }

  update(args: { where: { id: string }; data: Row }): Promise<Row> {
    const row = this.rows.find((r) => r.id === args.where.id);
    if (row === undefined) return Promise.reject(new Error("not found"));
    Object.assign(row, args.data);
    return Promise.resolve(row);
  }

  updateMany(args: { where: Record<string, unknown>; data: Row }): Promise<{ count: number }> {
    const hit = this.rows.filter((r) => matches(r, args.where));
    for (const r of hit) Object.assign(r, args.data);
    return Promise.resolve({ count: hit.length });
  }

  upsert(args: { where: Record<string, unknown>; create: Row; update: Row }): Promise<Row> {
    const row = this.rows.find((r) => matches(r, args.where));
    if (row !== undefined) return Promise.resolve(Object.assign(row, args.update));
    return this.create({ data: args.create });
  }
}

export class FakePrisma {
  readonly signingKey = new Table([["kid"]]);
  readonly masterKeyVersion = new Table([["version"]]);
  readonly auditEvent = new Table([["scope", "seq"]]);
  /** Simula una base caída: `$queryRaw` falla. */
  databaseDown = false;
  private lockHeld = false;
  /** Cuántas veces se intentó tomar el advisory lock y cuántas se obtuvo. */
  readonly lockAttempts = { tried: 0, acquired: 0 };

  $connect(): Promise<void> {
    return Promise.resolve();
  }

  $disconnect(): Promise<void> {
    return Promise.resolve();
  }

  $queryRaw(query: unknown): Promise<unknown[]> {
    if (this.databaseDown) return Promise.reject(new Error("connection refused"));
    const text =
      typeof query === "object" && query !== null && "sql" in query
        ? String((query as { sql: unknown }).sql)
        : "";
    if (text.includes("pg_try_advisory_xact_lock")) {
      this.lockAttempts.tried += 1;
      if (this.lockHeld) return Promise.resolve([{ locked: false }]);
      this.lockHeld = true;
      this.lockAttempts.acquired += 1;
      return Promise.resolve([{ locked: true }]);
    }
    return Promise.resolve([{ "?column?": 1 }]);
  }

  /** El lock `xact` se libera al terminar la transacción, igual que en PostgreSQL. */
  async $transaction<T>(fn: (tx: this) => Promise<T>): Promise<T> {
    const heldBefore = this.lockHeld;
    try {
      return await fn(this);
    } finally {
      if (!heldBefore) this.lockHeld = false;
    }
  }

  asPrisma(): PrismaService {
    return this as unknown as PrismaService;
  }
}
