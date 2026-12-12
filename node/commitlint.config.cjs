// Conventional commits. El tipo y el scope van en inglés; el asunto, en español.
module.exports = {
  extends: ["@commitlint/config-conventional"],
  rules: {
    "subject-case": [0],
    "header-max-length": [2, "always", 100],
    "body-max-line-length": [1, "always", 120],
    "scope-enum": [
      1,
      "always",
      [
        "core",
        "nestjs",
        "express",
        "client",
        "captcha-widget",
        "react",
        "auth-server",
        "admin-console",
        "java",
        "spec",
        "deploy",
        "ci",
        "docs",
        "deps",
        "release",
      ],
    ],
  },
};
