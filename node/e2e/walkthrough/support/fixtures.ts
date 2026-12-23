// `test` de Playwright con la build local de las UIs aplicada a cada contexto (ver local-build.ts).
import { test as base } from "@playwright/test";
import { applyLocalBuild } from "./local-build";

export { expect } from "@playwright/test";
export const test = base.extend({
  context: async ({ context }, use) => {
    await applyLocalBuild(context);
    await use(context);
  },
});
