// CLI de ceremonia de master key (SSS-1 §5, GKB-1 §4): generate, split, combine, verify-kcv.
// Patrón: command — `runCeremony` es puro respecto de su entorno (IO inyectado) para poder
// probarlo sin procesos. Los secretos se imprimen UNA vez y nunca se escriben a disco salvo con
// `--out`/`--out-dir` explícito (archivos 0600, sin sobrescribir). Cada acción se audita (stderr).
import { randomBytes } from "node:crypto";
import type { AuditAction, AuditSink } from "./audit.js";
import { fromHex, toHex, wipe } from "./bytes.js";
import { GuardianError } from "./errors.js";
import { kcv, verifyKcv } from "./gkb.js";
import { combineShares, splitSecret, xorCombine, xorSplit } from "./sss.js";

export interface CeremonyIo {
  stdin(): Promise<string>;
  out(line: string): void;
  err(line: string): void;
  /** Escribe un archivo nuevo (0600, falla si existe). */
  writeFile(path: string, data: string): Promise<void>;
  /** Segundos Unix. */
  now(): number;
}

const USAGE = `uso: guardian-keyceremony <comando> [opciones]
  generate     [--bytes N] [--out ARCHIVO]
  split        --mode shamir|xor --n N [--k K] (--generate [--bytes N] | --secret-stdin) [--out-dir DIR]
  combine      --mode shamir|xor [--share X ...] [--expected-kcv HEX] [--out ARCHIVO]   (shares por stdin, uno por línea)
  verify-kcv   --kcv HEX [--key-hex HEX]                                                 (o clave en hex por stdin)
`;

interface Args {
  readonly flags: Map<string, string>;
  readonly lists: Map<string, string[]>;
  readonly bools: Set<string>;
}

const VALUE_FLAGS = new Set([
  "bytes",
  "out",
  "mode",
  "n",
  "k",
  "out-dir",
  "expected-kcv",
  "kcv",
  "key-hex",
]);
const LIST_FLAGS = new Set(["share"]);
const BOOL_FLAGS = new Set(["generate", "secret-stdin"]);

function parseArgs(argv: readonly string[]): Args {
  const flags = new Map<string, string>();
  const lists = new Map<string, string[]>();
  const bools = new Set<string>();
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i] ?? "";
    if (!a.startsWith("--")) throw new GuardianError("USAGE");
    const name = a.slice(2);
    if (BOOL_FLAGS.has(name)) {
      bools.add(name);
    } else if (VALUE_FLAGS.has(name) || LIST_FLAGS.has(name)) {
      const v = argv[++i];
      if (v === undefined) throw new GuardianError("USAGE");
      if (LIST_FLAGS.has(name)) lists.set(name, [...(lists.get(name) ?? []), v]);
      else flags.set(name, v);
    } else {
      throw new GuardianError("USAGE");
    }
  }
  return { flags, lists, bools };
}

function intFlag(args: Args, name: string, def?: number): number {
  const raw = args.flags.get(name);
  if (raw === undefined) {
    if (def === undefined) throw new GuardianError("USAGE");
    return def;
  }
  if (!/^[0-9]{1,4}$/.test(raw)) throw new GuardianError("USAGE");
  return Number(raw);
}

function audit(io: CeremonyIo): AuditSink {
  return {
    record: (e) => {
      io.err(JSON.stringify({ audit: e }));
    },
  };
}

function record(io: CeremonyIo, action: AuditAction, keyKcv: string, reason: string): void {
  audit(io).record({ action, actor: "keyceremony-cli", kcv: keyKcv, reason, at: io.now() });
}

async function secretFromHexStdin(io: CeremonyIo): Promise<Buffer> {
  return fromHex((await io.stdin()).trim());
}

async function cmdGenerate(args: Args, io: CeremonyIo): Promise<void> {
  const bytes = intFlag(args, "bytes", 32);
  if (bytes < 32 || bytes > 1024) throw new GuardianError("INVALID_PARAMS");
  const root = randomBytes(bytes);
  const check = kcv(root);
  try {
    const out = args.flags.get("out");
    if (out !== undefined) {
      await io.writeFile(out, toHex(root) + "\n");
      io.out(`kcv=${check}`);
      io.out(`written=${out}`);
    } else {
      io.out(`root_hex=${toHex(root)}`);
      io.out(`kcv=${check}`);
    }
    record(io, "generate", check, "ceremony-generate");
  } finally {
    wipe(root);
  }
}

async function cmdSplit(args: Args, io: CeremonyIo): Promise<void> {
  const mode = args.flags.get("mode");
  const n = intFlag(args, "n");
  const generate = args.bools.has("generate");
  if (generate === args.bools.has("secret-stdin") || (mode !== "shamir" && mode !== "xor")) {
    throw new GuardianError("USAGE");
  }
  const secret = generate ? randomBytes(intFlag(args, "bytes", 32)) : await secretFromHexStdin(io);
  try {
    const rootKcv = kcv(secret);
    const pieces: { index: number; text: string; kcv?: string }[] =
      mode === "shamir"
        ? splitSecret(secret, intFlag(args, "k"), n).map((s) => ({ index: s.index, text: s.share }))
        : xorSplit(secret, n).components.map((c) => ({
            index: c.index,
            text: c.component,
            kcv: c.kcv,
          }));
    const dir = args.flags.get("out-dir");
    for (const p of pieces) {
      if (dir !== undefined) {
        const path = `${dir}/${mode}-${String(p.index)}.txt`;
        await io.writeFile(path, p.text + "\n");
        io.out(`${mode}[${String(p.index)}] written=${path}${p.kcv ? ` kcv=${p.kcv}` : ""}`);
      } else {
        io.out(`${mode}[${String(p.index)}]=${p.text}${p.kcv ? ` kcv=${p.kcv}` : ""}`);
      }
    }
    io.out(`root_kcv=${rootKcv}`);
    record(io, "split", rootKcv, `${mode}-n${String(n)}`);
  } finally {
    wipe(secret);
  }
}

async function cmdCombine(args: Args, io: CeremonyIo): Promise<void> {
  const mode = args.flags.get("mode");
  if (mode !== "shamir" && mode !== "xor") throw new GuardianError("USAGE");
  const fromStdin = (await io.stdin())
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l !== "");
  const pieces = [...(args.lists.get("share") ?? []), ...fromStdin];
  const expected = args.flags.get("expected-kcv");
  let secret: Buffer;
  let check: string;
  if (mode === "shamir") {
    ({ secret, kcv: check } = combineShares(pieces));
    if (expected !== undefined && !verifyKcv(secret, expected)) {
      wipe(secret);
      throw new GuardianError("KCV_MISMATCH");
    }
  } else {
    ({ root: secret, kcv: check } = xorCombine(pieces, expected));
  }
  try {
    const out = args.flags.get("out");
    if (out !== undefined) {
      await io.writeFile(out, toHex(secret) + "\n");
      io.out(`kcv=${check}`);
      io.out(`written=${out}`);
    } else {
      io.out(`root_hex=${toHex(secret)}`);
      io.out(`kcv=${check}`);
    }
    record(io, "combine", check, mode);
  } finally {
    wipe(secret);
  }
}

async function cmdVerifyKcv(args: Args, io: CeremonyIo): Promise<number> {
  const expected = args.flags.get("kcv");
  if (expected === undefined) throw new GuardianError("USAGE");
  const hex = args.flags.get("key-hex");
  const key = hex !== undefined ? fromHex(hex) : await secretFromHexStdin(io);
  try {
    const ok = verifyKcv(key, expected);
    io.out(ok ? "kcv=match" : "kcv=mismatch");
    record(io, "verify-kcv", kcv(key), ok ? "match" : "mismatch");
    return ok ? 0 : 1;
  } finally {
    wipe(key);
  }
}

/** Ejecuta la CLI. Devuelve el código de salida (0 ok, 1 error, 2 uso). */
export async function runCeremony(argv: readonly string[], io: CeremonyIo): Promise<number> {
  const [cmd, ...rest] = argv;
  try {
    if (cmd === undefined || !["generate", "split", "combine", "verify-kcv"].includes(cmd)) {
      io.err(USAGE);
      return 2;
    }
    const args = parseArgs(rest);
    switch (cmd) {
      case "generate":
        await cmdGenerate(args, io);
        return 0;
      case "split":
        await cmdSplit(args, io);
        return 0;
      case "combine":
        await cmdCombine(args, io);
        return 0;
      default:
        return await cmdVerifyKcv(args, io);
    }
  } catch (e) {
    if (e instanceof GuardianError && e.code === "USAGE") {
      io.err(USAGE);
      return 2;
    }
    // solo el código: nunca el contenido de la entrada
    io.err(`error: ${e instanceof GuardianError ? e.code : "UNEXPECTED_ERROR"}`);
    return 1;
  }
}
