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
  transform: { "^.+\\.ts$": ["ts-jest", { tsconfig: "<rootDir>/tsconfig.json" }] },
};
