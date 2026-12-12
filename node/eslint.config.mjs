// ESLint flat config compartida: strictTypeChecked + stylisticTypeChecked con projectService.
//  - `no-explicit-any` y la familia `no-unsafe-*` en error: se usa `unknown` con narrowing.
//  - Los disables exigen descripción y no pueden ser ilimitados (eslint-comments).
//  - Fronteras entre paquetes: los adapters no tocan `crypto` ni rutas internas del core
//    (ver .context/rules/architecture.md).
import comments from "@eslint-community/eslint-plugin-eslint-comments/configs";
import tseslint from "typescript-eslint";

// Adapters: solo hablan con el core a través de su API pública y nunca hacen criptografía propia.
const ADAPTER_PACKAGES = ["nestjs", "express", "client", "react"];

const adapterBoundaries = {
  paths: [
    {
      name: "node:crypto",
      message: "Un adapter no usa criptografía propia: usar @josepanz/guardian-core.",
    },
    {
      name: "crypto",
      message: "Un adapter no usa criptografía propia: usar @josepanz/guardian-core.",
    },
  ],
  patterns: [
    {
      // `/access` es el subpath público apto para navegador (sin `node:crypto`).
      group: [
        "@josepanz/guardian-core/*",
        "!@josepanz/guardian-core/access",
        "**/core/src/**",
        "**/core/dist/**",
      ],
      message:
        "Solo se importa la API pública: '@josepanz/guardian-core' o su subpath '/access' (sin rutas internas).",
    },
  ],
};

export default tseslint.config(
  { ignores: ["**/dist/**", "**/coverage/**", "**/node_modules/**"] },
  ...tseslint.configs.strictTypeChecked,
  ...tseslint.configs.stylisticTypeChecked,
  comments.recommended,
  {
    languageOptions: { parserOptions: { projectService: true } },
    rules: {
      "@typescript-eslint/no-explicit-any": "error",
      "@typescript-eslint/no-unsafe-assignment": "error",
      "@typescript-eslint/no-unsafe-member-access": "error",
      "@typescript-eslint/no-unsafe-call": "error",
      "@typescript-eslint/no-unsafe-return": "error",
      "@typescript-eslint/no-unsafe-argument": "error",
      "@typescript-eslint/consistent-type-imports": "error",
      "@eslint-community/eslint-comments/require-description": "error",
      "@eslint-community/eslint-comments/no-unlimited-disable": "error",
      eqeqeq: ["error", "always"],
      "no-console": "error",
    },
  },
  {
    // Archivos JS de configuración: fuera del proyecto TS, sin chequeo de tipos.
    files: ["**/*.{js,mjs,cjs}"],
    ...tseslint.configs.disableTypeChecked,
  },
  ...ADAPTER_PACKAGES.map((pkg) => ({
    files: [`packages/${pkg}/**/*.{ts,tsx}`],
    rules: { "no-restricted-imports": ["error", adapterBoundaries] },
  })),
);
