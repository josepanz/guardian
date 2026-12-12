// Formatea solo lo que se commitea. Java se formatea con Spotless (Gradle), no acá.
export default {
  "*.{ts,tsx,js,mjs,cjs,json,yml,yaml,md}": "prettier --write --ignore-unknown",
};
