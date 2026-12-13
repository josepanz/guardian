import { kcv } from "@josepanz/guardian-core";
import type { PrismaService } from "../prisma/prisma.service";
import { DbMasterKeyProvider } from "./db-master-key.provider";
import { KekSet, wrapRoot } from "./kek";

interface Row {
  id: string;
  version: number;
  state: "active" | "verify_only" | "retired" | "pending";
  kcv: string;
  wrappedRoot: Uint8Array | null;
  kekVersion: number | null;
}

const KEK1 = Buffer.alloc(32, 0x21);
const KEK2 = Buffer.alloc(32, 0x42);
const ROOT1 = Buffer.alloc(32, 0x11);
const ROOT2 = Buffer.alloc(32, 0x22);

const row = (
  version: number,
  root: Buffer,
  state: Row["state"],
  kek = KEK1,
  kekVersion = 1,
): Row => ({
  id: `id-${String(version)}`,
  version,
  state,
  kcv: kcv(root),
  wrappedRoot: wrapRoot(kek, version, root),
  kekVersion,
});

function fakePrisma(rows: Row[]): PrismaService & { rows: Row[] } {
  return {
    rows,
    masterKeyVersion: {
      findMany: () => Promise.resolve([...rows].sort((a, b) => a.version - b.version)),
      create: ({ data }: { data: Omit<Row, "id"> }) => {
        rows.push({ id: `id-${String(data.version)}`, ...data });
        return Promise.resolve({});
      },
    },
  } as unknown as PrismaService & { rows: Row[] };
}

const keks = (): KekSet =>
  new KekSet([
    [1, KEK1],
    [2, KEK2],
  ]);

describe("DbMasterKeyProvider", () => {
  it("carga las versiones active y verify-only; ignora pending y retired", async () => {
    const prisma = fakePrisma([
      row(1, ROOT1, "verify_only"),
      row(2, ROOT2, "active"),
      row(3, Buffer.alloc(32, 0x33), "pending"),
      row(4, Buffer.alloc(32, 0x44), "retired"),
    ]);
    const mats = await new DbMasterKeyProvider(prisma, keks(), { bootstrap: false }).load();
    expect(mats.map((m) => [m.version, m.state])).toEqual([
      [1, "verify-only"],
      [2, "active"],
    ]);
    expect(Buffer.from(mats[1]?.root ?? []).equals(ROOT2)).toBe(true);
  });

  it("base vacía sin bootstrap: falla cerrado", async () => {
    const prisma = fakePrisma([]);
    await expect(
      new DbMasterKeyProvider(prisma, keks(), { bootstrap: false }).load(),
    ).rejects.toThrow(/MASTER_KEY_MISSING/);
    expect(prisma.rows).toHaveLength(0);
  });

  it("base vacía con bootstrap: crea la v1 activa, envuelta con la KEK más nueva y con su KCV", async () => {
    const prisma = fakePrisma([]);
    const mats = await new DbMasterKeyProvider(prisma, keks(), { bootstrap: true }).load();
    expect(mats).toHaveLength(1);
    const created = prisma.rows[0];
    expect(created).toMatchObject({ version: 1, state: "active", kekVersion: 2 });
    expect(created?.kcv).toBe(kcv(mats[0]?.root ?? Buffer.alloc(0)));
    // La base no guarda la ROOT en claro.
    expect(Buffer.from(created?.wrappedRoot ?? []).includes(Buffer.from(mats[0]?.root ?? []))).toBe(
      false,
    );
  });

  it("con filas y bootstrap=true NO crea nada (solo la base vacía se inicializa)", async () => {
    const prisma = fakePrisma([row(1, ROOT1, "active")]);
    await new DbMasterKeyProvider(prisma, keks(), { bootstrap: true }).load();
    expect(prisma.rows).toHaveLength(1);
  });

  it("KEK incorrecta: falla cerrado", async () => {
    const prisma = fakePrisma([row(1, ROOT1, "active", KEK2, 1)]); // guardada con KEK2 pero dice v1
    await expect(
      new DbMasterKeyProvider(prisma, keks(), { bootstrap: false }).load(),
    ).rejects.toThrow(/ROOT_UNWRAP_FAILED/);
  });

  it("KEK de la versión ausente: falla cerrado", async () => {
    const prisma = fakePrisma([row(1, ROOT1, "active", KEK1, 9)]);
    await expect(
      new DbMasterKeyProvider(prisma, keks(), { bootstrap: false }).load(),
    ).rejects.toThrow(/KEK_VERSION_UNKNOWN/);
  });

  it("KCV que no coincide: falla cerrado", async () => {
    const bad = { ...row(1, ROOT1, "active"), kcv: "000000" };
    await expect(
      new DbMasterKeyProvider(fakePrisma([bad]), keks(), { bootstrap: false }).load(),
    ).rejects.toThrow(/MASTER_KEY_KCV_MISMATCH/);
  });

  it("fila espejo de otro provider (sin ROOT envuelta): falla cerrado y no hace bootstrap", async () => {
    const mirror: Row = {
      id: "x",
      version: 1,
      state: "active",
      kcv: "abcdef",
      wrappedRoot: null,
      kekVersion: null,
    };
    const prisma = fakePrisma([mirror]);
    await expect(
      new DbMasterKeyProvider(prisma, keks(), { bootstrap: true }).load(),
    ).rejects.toThrow(/MASTER_KEY_NOT_WRAPPED/);
    expect(prisma.rows).toHaveLength(1);
  });
});
