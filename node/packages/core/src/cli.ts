#!/usr/bin/env node
// Entrada del binario `guardian-keyceremony`: cablea el IO real a `runCeremony`.
import { writeFile } from "node:fs/promises";
import { runCeremony, type CeremonyIo } from "./ceremony.js";

async function readStdin(): Promise<string> {
  if (process.stdin.isTTY) return "";
  const chunks: Buffer[] = [];
  for await (const c of process.stdin) chunks.push(Buffer.from(c as Uint8Array));
  return Buffer.concat(chunks).toString("utf8");
}

const io: CeremonyIo = {
  stdin: readStdin,
  out: (l) => process.stdout.write(l + "\n"),
  err: (l) => process.stderr.write(l + "\n"),
  writeFile: (path, data) => writeFile(path, data, { mode: 0o600, flag: "wx" }),
  now: () => Math.floor(Date.now() / 1000),
};

void runCeremony(process.argv.slice(2), io).then((code) => {
  process.exitCode = code;
});
