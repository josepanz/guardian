// ESLint de los e2e de navegador: la config compartida con tipos.
import root from "../eslint.config.mjs";

export default [
  ...root,
  // `walkthrough/` es el recorrido manual contra una demo (no corre en el CI): se tipa con su propio
  // tsconfig (`pnpm typecheck`) pero no se somete a la lint estricta de los e2e del pipeline.
  {
    ignores: ["eslint.config.mjs", "playwright-report/**", "test-results/**", "walkthrough/**"],
  },
  {
    files: ["**/*.ts"],
    languageOptions: {
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
    },
  },
];
