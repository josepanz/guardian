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
  setupFilesAfterEnv: ["<rootDir>/test/support/noble-esm.ts"],
  // jose 6 y @noble/* (post-cuántico del core) son solo ESM: jest corre en CommonJS y no hace
  // `require(esm)` dentro de su sandbox, así que se transpilan.
  transform: {
    "^.+\\.ts$": ["ts-jest", { tsconfig: "<rootDir>/tsconfig.json" }],
    "[\\\\/](jose|@noble)[\\\\/].+\\.js$": [
      "ts-jest",
      { tsconfig: { allowJs: true, module: "CommonJS", target: "ES2023", esModuleInterop: true } },
    ],
  },
  transformIgnorePatterns: [
    "[\\\\/]node_modules[\\\\/](?!\\.pnpm[\\\\/](jose@|@noble\\+)|jose[\\\\/]|@noble[\\\\/])",
  ],
};
