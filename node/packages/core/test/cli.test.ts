// CLI de ceremonia: IO inyectado, sin procesos. Verifica que los secretos se impriman una vez,
// que no se escriban a disco sin --out/--out-dir y que los errores no filtren la entrada.
import { describe, expect, it } from "vitest";
import { runCeremony, type CeremonyIo } from "../src/ceremony.js";

interface Harness {
  io: CeremonyIo;
  out: string[];
  err: string[];
  files: Map<string, string>;
}

function harness(stdin = ""): Harness {
  const out: string[] = [];
  const err: string[] = [];
  const files = new Map<string, string>();
  const io: CeremonyIo = {
    stdin: () => Promise.resolve(stdin),
    out: (l) => out.push(l),
    err: (l) => err.push(l),
    writeFile: (p, d) => {
      if (files.has(p)) return Promise.reject(new Error("EEXIST"));
      files.set(p, d);
      return Promise.resolve();
    },
    now: () => 1_700_000_000,
  };
  return { io, out, err, files };
}

const field = (lines: string[], name: string): string => {
  const l = lines.find((x) => x.startsWith(`${name}=`));
  if (l === undefined) throw new Error(`falta ${name}`);
  return l.slice(name.length + 1);
};

describe("guardian-keyceremony", () => {
  it("generate imprime la ROOT una vez y audita sin material", async () => {
    const h = harness();
    expect(await runCeremony(["generate"], h.io)).toBe(0);
    const root = field(h.out, "root_hex");
    expect(root).toMatch(/^[0-9a-f]{64}$/);
    expect(field(h.out, "kcv")).toMatch(/^[0-9a-f]{6}$/);
    expect(h.files.size).toBe(0);
    expect(h.err.join("\n")).toContain('"action":"generate"');
    expect(h.err.join("\n")).not.toContain(root);
  });

  it("generate --out escribe el archivo y no imprime la ROOT", async () => {
    const h = harness();
    expect(await runCeremony(["generate", "--bytes", "48", "--out", "root.hex"], h.io)).toBe(0);
    const written = h.files.get("root.hex") ?? "";
    expect(written.trim()).toMatch(/^[0-9a-f]{96}$/);
    expect(h.out.join("\n")).not.toContain(written.trim());
    // no sobrescribe
    expect(await runCeremony(["generate", "--out", "root.hex"], h.io)).toBe(1);
    expect(await runCeremony(["generate", "--bytes", "8"], h.io)).toBe(1);
  });

  it("split shamir (--generate) y combine reconstruyen la misma ROOT", async () => {
    const s = harness();
    expect(
      await runCeremony(["split", "--mode", "shamir", "--k", "2", "--n", "3", "--generate"], s.io),
    ).toBe(0);
    const shares = s.out
      .filter((l) => l.startsWith("shamir["))
      .map((l) => l.slice(l.indexOf("=") + 1));
    expect(shares).toHaveLength(3);
    const kcv = field(s.out, "root_kcv");
    expect(s.out.join("\n")).not.toContain("root_hex");

    const c = harness(shares.slice(1).join("\n") + "\n");
    expect(await runCeremony(["combine", "--mode", "shamir", "--expected-kcv", kcv], c.io)).toBe(0);
    expect(field(c.out, "kcv")).toBe(kcv);

    const bad = harness(shares.slice(1).join("\n"));
    expect(
      await runCeremony(["combine", "--mode", "shamir", "--expected-kcv", "000000"], bad.io),
    ).toBe(1);
    expect(bad.err.join("\n")).toContain("error: KCV_MISMATCH");

    const viaArg = harness();
    const args = [
      "combine",
      "--mode",
      "shamir",
      ...shares.slice(0, 2).flatMap((x) => ["--share", x]),
    ];
    expect(await runCeremony(args, viaArg.io)).toBe(0);
    expect(field(viaArg.out, "kcv")).toBe(kcv);
  });

  it("split xor desde stdin con --out-dir: escribe archivos y no imprime los componentes", async () => {
    const root = "00".repeat(16) + "ff".repeat(16);
    const s = harness(root);
    const code = await runCeremony(
      ["split", "--mode", "xor", "--n", "3", "--secret-stdin", "--out-dir", "dir"],
      s.io,
    );
    expect(code).toBe(0);
    expect([...s.files.keys()].sort()).toEqual(["dir/xor-1.txt", "dir/xor-2.txt", "dir/xor-3.txt"]);
    expect(s.out.join("\n")).not.toContain("xor1.");
    const comps = [...s.files.values()].map((v) => v.trim());
    const c = harness(comps.join("\n"));
    expect(await runCeremony(["combine", "--mode", "xor", "--out", "root.out"], c.io)).toBe(0);
    expect(c.files.get("root.out")?.trim()).toBe(root);
    const missing = harness(comps.slice(1).join("\n"));
    expect(await runCeremony(["combine", "--mode", "xor"], missing.io)).toBe(1);
    expect(missing.err.join("\n")).toContain("INSUFFICIENT_COMPONENTS");
  });

  it("split xor a stdout imprime componentes con su KCV", async () => {
    const s = harness();
    expect(await runCeremony(["split", "--mode", "xor", "--n", "2", "--generate"], s.io)).toBe(0);
    expect(s.out.filter((l) => l.startsWith("xor[")).every((l) => /kcv=[0-9a-f]{6}$/.test(l))).toBe(
      true,
    );
  });

  it("verify-kcv devuelve 0 si coincide y 1 si no, sin imprimir la clave", async () => {
    const key = "ab".repeat(32);
    const g = harness(key);
    expect(await runCeremony(["verify-kcv", "--kcv", "000000"], g.io)).toBe(1);
    expect(g.out).toContain("kcv=mismatch");
    const real = g.err.join("\n").match(/"kcv":"([0-9a-f]{6})"/)?.[1] ?? "";
    expect(real).toMatch(/^[0-9a-f]{6}$/);
    const ok = harness();
    expect(await runCeremony(["verify-kcv", "--kcv", real, "--key-hex", key], ok.io)).toBe(0);
    expect(ok.out.join("\n")).not.toContain(key);
  });

  it("uso incorrecto devuelve 2 y los errores no filtran la entrada", async () => {
    for (const argv of [
      [],
      ["otro"],
      ["generate", "--zzz"],
      ["generate", "posicional"],
      ["generate", "--bytes"],
      ["generate", "--bytes", "abc"],
      ["split", "--mode", "shamir", "--n", "3"],
      ["split", "--mode", "raro", "--n", "3", "--generate"],
      ["split", "--mode", "shamir", "--generate", "--secret-stdin", "--n", "3", "--k", "2"],
      ["combine"],
      ["verify-kcv"],
      ["split", "--mode", "shamir", "--generate", "--k", "2"],
    ]) {
      const h = harness();
      expect(await runCeremony(argv, h.io), argv.join(" ")).toBe(2);
    }
    const secret = "zz".repeat(32);
    const h = harness(secret);
    expect(await runCeremony(["split", "--mode", "xor", "--n", "2", "--secret-stdin"], h.io)).toBe(
      1,
    );
    expect(h.err.join("\n")).toBe("error: BAD_ENCODING");
    const sh = harness("sss1.basura");
    expect(await runCeremony(["combine", "--mode", "shamir"], sh.io)).toBe(1);
    expect(sh.err.join("\n")).toBe("error: INVALID_SHARE");
  });
});
