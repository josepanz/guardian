// El server usa jest (convención NestJS); las librerías usan vitest.
/** @type {import('jest').Config} */
module.exports = {
  testEnvironment: "node",
  testMatch: [
    "<rootDir>/src/**/*.spec.ts",
    "<rootDir>/prisma/**/*.spec.ts",
    "<rootDir>/test/**/*.e2e-spec.ts",
  ],
  setupFiles: ["<rootDir>/test/support/silence-logs.ts"],
  // jose 6 es solo ESM: jest corre en CommonJS y no hace `require(esm)` en Node 22, así que se transpila.
  transform: {
    "^.+\\.ts$": ["ts-jest", { tsconfig: "<rootDir>/tsconfig.json" }],
    "[\\\\/]jose[\\\\/].+\\.js$": [
      "ts-jest",
      { tsconfig: { allowJs: true, module: "CommonJS", target: "ES2023", esModuleInterop: true } },
    ],
  },
  transformIgnorePatterns: ["[\\\\/]node_modules[\\\\/](?!\\.pnpm[\\\\/]jose@|jose[\\\\/])"],
};
