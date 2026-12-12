// ESLint del auth-server: la config compartida más las reglas de capas.
//  - api -> modules -> core, más common: una capa inferior no importa de una superior.
//  - `process.env` solo en core/config (y en el seed, que lo lee a través de readProcessEnv).
import root from "../../eslint.config.mjs";

const layer = (from, forbidden) => ({
  files: [`${from}/**/*.ts`],
  rules: {
    "no-restricted-imports": [
      "error",
      {
        patterns: forbidden.map((p) => ({
          group: [`**/${p}/**`, `**/${p}`],
          message: `Capa inválida: ${from} no puede importar de ${p} (api -> modules -> core).`,
        })),
      },
    ],
  },
});

export default [
  ...root,
  {
    ignores: [
      "scripts/*.cjs",
      "prisma/migrations/**",
      "eslint.config.mjs",
      "vitest.config.mts",
      "vitest.integration.config.mts",
    ],
  },
  {
    // Con decoradores de Nest (inyección por metadatos de tipo) la regla de `import type` necesita
    // información de tipos para no marcar como solo-tipo un import que el contenedor DI necesita.
    files: ["**/*.ts"],
    languageOptions: {
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
    },
    rules: {
      "@typescript-eslint/no-extraneous-class": ["error", { allowWithDecorator: true }],
    },
  },
  layer("src/core", ["api", "modules"]),
  layer("src/modules", ["api"]),
  layer("src/common", ["api", "modules"]),
  {
    files: ["src/**/*.ts", "prisma/**/*.ts"],
    ignores: ["src/core/config/**"],
    rules: {
      "no-restricted-properties": [
        "error",
        {
          object: "process",
          property: "env",
          message: "No usar process.env fuera de src/core/config; inyectar APP_CONFIG.",
        },
      ],
    },
  },
];
