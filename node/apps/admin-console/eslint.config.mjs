// ESLint de login-ui: la config compartida (strictTypeChecked, sin `any`) más reglas de React
// Hooks y de accesibilidad (jsx-a11y). Sin `console.*` ni almacenamiento en el navegador: los
// tokens no pasan por JavaScript y no se guarda nada en localStorage/sessionStorage.
import jsxA11y from "eslint-plugin-jsx-a11y";
import reactHooks from "eslint-plugin-react-hooks";
import root from "../../eslint.config.mjs";

export default [
  ...root,
  { ignores: ["eslint.config.mjs"] },
  {
    files: ["**/*.{ts,tsx}"],
    languageOptions: {
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
    },
    plugins: { "react-hooks": reactHooks, "jsx-a11y": jsxA11y },
    rules: {
      ...reactHooks.configs.recommended.rules,
      ...jsxA11y.flatConfigs.recommended.rules,
      "no-restricted-globals": [
        "error",
        {
          name: "localStorage",
          message: "Sin tokens ni datos en el almacenamiento del navegador.",
        },
        {
          name: "sessionStorage",
          message: "Sin tokens ni datos en el almacenamiento del navegador.",
        },
      ],
      "no-restricted-properties": [
        "error",
        {
          object: "window",
          property: "localStorage",
          message: "Sin almacenamiento en el navegador.",
        },
        {
          object: "window",
          property: "sessionStorage",
          message: "Sin almacenamiento en el navegador.",
        },
      ],
    },
  },
  {
    // Lo único que se guarda en el navegador: la preferencia de idioma (clave "gd-admin-lang") y los
    // flags booleanos de "tutorial ya visto" (clave versionada "gd-admin-tours:v1") y la apariencia
    // elegida (clave "gd-admin-scheme"); las pruebas los leen y los limpian. Nunca tokens ni datos de sesión.
    files: [
      "src/i18n/storage.ts",
      "src/i18n/i18n.test.tsx",
      "src/tour/tour-storage.ts",
      "src/tour/tour.test.tsx",
      "src/test/setup.ts",
      "src/theme/scheme-storage.ts",
      "src/captcha-console.test.tsx",
    ],
    rules: { "no-restricted-properties": "off", "no-restricted-globals": "off" },
  },
];
