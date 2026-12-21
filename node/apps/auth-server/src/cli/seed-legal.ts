// `legalDocuments` del seed.json (oleada 19d): documentos legales iniciales del tenant de plataforma.
// Patrón: parseo puro (razones por nombre de campo, nunca valores) + aplicación idempotente dentro de
// la transacción del seed. Solo AGREGA y de forma conservadora: crea la versión 1 de un tipo SOLO si el
// tenant nunca tuvo un documento de ese tipo (ni vivo ni borrado). Un cambio de texto después se publica
// por la API (con step-up y auditoría): el seed jamás fuerza una re-aceptación.
import type { Prisma } from "@prisma/client";
import {
  contentProblems,
  isLegalType,
  normalizeContent,
  type LegalContent,
  type LegalType,
} from "../modules/legal/legal-rules";

export interface LegalDocumentSeed {
  readonly type: LegalType;
  readonly required: boolean;
  readonly content: LegalContent;
}

export interface LegalSeedReport {
  readonly documentsCreated: number;
}

const MAX_DOCUMENTS = 10;

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/** `legalDocuments` del seed.json -> lista validada (los problemas se agregan a `problems`). */
export function parseLegalDocuments(
  raw: unknown,
  problems: string[],
): readonly LegalDocumentSeed[] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw) || raw.length > MAX_DOCUMENTS) {
    problems.push("seed.json legalDocuments: lista inválida");
    return [];
  }
  const out: LegalDocumentSeed[] = [];
  raw.forEach((item, i) => {
    const at = `seed.json legalDocuments[${String(i)}]`;
    if (!isRecord(item)) {
      problems.push(`${at}: debe ser un objeto`);
      return;
    }
    if (!isLegalType(item.type)) {
      problems.push(`${at}.type: inválido`);
      return;
    }
    if (out.some((o) => o.type === item.type)) {
      problems.push(`${at}.type: repetido`);
      return;
    }
    if (item.required !== undefined && typeof item.required !== "boolean") {
      problems.push(`${at}.required: debe ser booleano`);
      return;
    }
    if (contentProblems(item.content).length > 0) {
      problems.push(`${at}.content: inválido`);
      return;
    }
    out.push({
      type: item.type,
      required: item.required ?? true,
      content: normalizeContent(item.content),
    });
  });
  return out;
}

type Tx = Prisma.TransactionClient;

/** Aplica los documentos del seed al tenant dado. Idempotente: nunca toca un tipo que ya tuvo documento. */
export async function applyLegalDocuments(
  tx: Tx,
  tenantId: string,
  seeds: readonly LegalDocumentSeed[],
  now: Date,
): Promise<LegalSeedReport> {
  let documentsCreated = 0;
  for (const seed of seeds) {
    const existing = await tx.legalDocument.findFirst({ where: { tenantId, type: seed.type } });
    if (existing !== null) continue;
    await tx.legalDocument.create({
      data: {
        tenantId,
        type: seed.type,
        version: 1,
        content: seed.content,
        required: seed.required,
        effectiveFrom: now,
      },
    });
    documentsCreated += 1;
  }
  return { documentsCreated };
}
