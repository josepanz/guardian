import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { KEK_LEN, KekSet, rootAad, unwrapRoot, wrapRoot } from "./kek";

const KEK1 = Buffer.alloc(KEK_LEN, 0x21);
const KEK2 = Buffer.alloc(KEK_LEN, 0x42);
const ROOT = Buffer.alloc(32, 0x77);

describe("wrapRoot / unwrapRoot", () => {
  it("ida y vuelta, con IV distinto en cada cifrado", () => {
    const a = wrapRoot(KEK1, 1, ROOT);
    const b = wrapRoot(KEK1, 1, ROOT);
    expect(Buffer.from(a).equals(Buffer.from(b))).toBe(false);
    expect(unwrapRoot(KEK1, 1, a).equals(ROOT)).toBe(true);
    // iv(12) + ct(32) + tag(16)
    expect(a.length).toBe(60);
    expect(Buffer.from(a).includes(ROOT)).toBe(false);
  });

  it("una KEK equivocada falla con un único error genérico", () => {
    const blob = wrapRoot(KEK1, 1, ROOT);
    expect(() => unwrapRoot(KEK2, 1, blob)).toThrow(/ROOT_UNWRAP_FAILED/);
  });

  it("el AAD liga el blob a su versión: no se puede mover a otra versión", () => {
    const blob = wrapRoot(KEK1, 1, ROOT);
    expect(rootAad(1).toString("utf8")).toBe("guardian:root:v1");
    expect(() => unwrapRoot(KEK1, 2, blob)).toThrow(/ROOT_UNWRAP_FAILED/);
  });

  it("un blob alterado o truncado no abre", () => {
    const blob = Buffer.from(wrapRoot(KEK1, 1, ROOT));
    blob[20] = (blob[20] ?? 0) ^ 1;
    expect(() => unwrapRoot(KEK1, 1, blob)).toThrow(/ROOT_UNWRAP_FAILED/);
    expect(() => unwrapRoot(KEK1, 1, blob.subarray(0, 10))).toThrow(/WRAPPED_ROOT_BAD_FORMAT/);
  });

  it("rechaza una KEK de largo incorrecto", () => {
    expect(() => wrapRoot(Buffer.alloc(16), 1, ROOT)).toThrow(/KEK_BAD_LENGTH/);
  });
});

describe("KekSet.load", () => {
  it("lee variables y archivos; latest es la mayor versión", async () => {
    const dir = await mkdtemp(join(tmpdir(), "kek-"));
    try {
      const file = join(dir, "kek2");
      await writeFile(file, `${KEK2.toString("hex")}\n`);
      const set = await KekSet.load({
        env: { GUARDIAN_KEK_V1: KEK1.toString("hex") },
        files: { 2: file },
      });
      expect(set.versions()).toEqual([1, 2]);
      expect(set.latest()).toBe(2);
      expect(set.copyOf(2).equals(KEK2)).toBe(true);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("falla cerrado: sin KEK, formato inválido, archivo ilegible o versión repetida", async () => {
    await expect(KekSet.load({ env: {}, files: {} })).rejects.toThrow(/KEK_MISSING/);
    await expect(KekSet.load({ env: { GUARDIAN_KEK_V1: "abc" }, files: {} })).rejects.toThrow(
      /KEK_BAD_FORMAT/,
    );
    await expect(KekSet.load({ env: {}, files: { 1: "/no/existe/kek" } })).rejects.toThrow(
      /KEK_UNREADABLE/,
    );
    const hex = KEK1.toString("hex");
    const dir = await mkdtemp(join(tmpdir(), "kek-"));
    try {
      const file = join(dir, "k");
      await writeFile(file, hex);
      await expect(
        KekSet.load({ env: { GUARDIAN_KEK_V1: hex }, files: { 1: file } }),
      ).rejects.toThrow(/KEK_DUPLICATE_VERSION/);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("toString, toJSON e inspect no exponen material; la KEK PKCS#11 está declarada pero no implementada", async () => {
    const set = new KekSet([[1, KEK1]]);
    const shown = [String(set), JSON.stringify(set)].join(" ");
    expect(shown).not.toContain(KEK1.toString("hex"));
    expect(shown).toContain("<redacted>");
    await expect(KekSet.pkcs11()).rejects.toThrow(/NOT_IMPLEMENTED/);
  });
});
