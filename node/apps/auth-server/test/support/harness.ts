// Armado de servicios reales sobre FakePrisma (sin base ni Redis). Patrón: composición manual —
// se instancian los mismos servicios que usa Nest, con un reloj controlable.
import { ClockService } from "../../src/core/crypto/clock.service";
import { KeyRingService } from "../../src/core/crypto/key-ring.service";
import type { AppConfig } from "../../src/core/config";
import { AuditService } from "../../src/modules/audit/audit.service";
import { PrismaSigningKeyRepository } from "../../src/modules/signing-keys/prisma-signing-key.repository";
import { SigningKeysService } from "../../src/modules/signing-keys/signing-keys.service";
import { FakePrisma } from "./fake-prisma";
import { testConfig } from "./test-env";

export class FakeClock extends ClockService {
  constructor(private ms = Date.UTC(2026, 0, 1, 12, 0, 0)) {
    super();
  }
  protected override nowMs(): number {
    return this.ms;
  }
  advanceSeconds(s: number): void {
    this.ms += s * 1000;
  }
}

export async function buildHarness(
  overrides: Record<string, string> = {},
  prisma: FakePrisma = new FakePrisma(),
): Promise<{
  config: AppConfig;
  prisma: FakePrisma;
  clock: FakeClock;
  keys: KeyRingService;
  audit: AuditService;
  repo: PrismaSigningKeyRepository;
  signing: SigningKeysService;
}> {
  const config = testConfig(overrides);
  const clock = new FakeClock();
  const keys = new KeyRingService(config);
  await keys.onModuleInit();
  const audit = new AuditService(prisma.asPrisma(), keys, clock);
  const repo = new PrismaSigningKeyRepository(prisma.asPrisma());
  const signing = new SigningKeysService(config, repo, keys, clock, audit);
  return { config, prisma, clock, keys, audit, repo, signing };
}
