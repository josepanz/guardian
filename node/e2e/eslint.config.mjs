// ESLint de los e2e de navegador: la config compartida con tipos.
import root from "../eslint.config.mjs";

export default [
  ...root,
  { ignores: ["eslint.config.mjs", "playwright-report/**", "test-results/**"] },
  {
    files: ["**/*.ts"],
    languageOptions: {
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
    },
  },
];
