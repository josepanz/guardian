import { previewCaptchaSites, runSeed, type CaptchaSeedDeps } from "./seed-run";
import { resolveSeedPlan } from "./seed-settings";

const plan = resolveSeedPlan(
  {
    GUARDIAN_SEED_ADMIN_EMAIL: "admin@example.com",
    GUARDIAN_SEED_ADMIN_PASSWORD: "una-clave-larga-y-unica-2026",
    GUARDIAN_SEED_TX_TIMEOUT_MS: "120000",
    GUARDIAN_SEED_TX_MAX_WAIT_MS: "20000",
  },
  { dryRun: false },
);
const OPTIONS = { timeout: 120_000, maxWait: 20_000 };

describe("seed: plazos de la transacción", () => {
  it("el seed abre su transacción con los plazos del plan", async () => {
    const $transaction = vi.fn().mockResolvedValue({});
    await runSeed({ $transaction }, plan, {});
    expect($transaction).toHaveBeenCalledExactlyOnceWith(expect.any(Function), OPTIONS);
  });

  it("el dry-run de sitios también", async () => {
    const $transaction = vi.fn().mockResolvedValue({ report: {} });
    await previewCaptchaSites({ $transaction }, plan, {} as CaptchaSeedDeps);
    expect($transaction).toHaveBeenCalledExactlyOnceWith(expect.any(Function), OPTIONS);
  });
});
