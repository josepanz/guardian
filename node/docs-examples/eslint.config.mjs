// ESLint del test docs-examples: la config compartida con tipos.
import root from "../eslint.config.mjs";

export default [
  ...root,
  { ignores: ["eslint.config.mjs", ".snippets/**"] },
  {
    files: ["**/*.ts"],
    languageOptions: {
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
    },
  },
];
