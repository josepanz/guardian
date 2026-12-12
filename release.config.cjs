// semantic-release en modo lockstep: una sola versión para npm, Maven y la imagen de contenedor.
// El pipeline que lo ejecuta llega en la oleada 11; los plugins se instalan ahí.
// Ramas: master = estable, develop = prerelease "develop", qa = prerelease "qa".
module.exports = {
  branches: [
    "master",
    { name: "qa", prerelease: "qa" },
    { name: "develop", prerelease: "develop" },
  ],
  tagFormat: "v${version}",
  plugins: [
    "@semantic-release/commit-analyzer",
    "@semantic-release/release-notes-generator",
    ["@semantic-release/changelog", { changelogFile: "CHANGELOG.md" }],
    [
      "@semantic-release/exec",
      {
        // Propaga la versión a los dos builds (npm y Gradle).
        prepareCmd: "node scripts/set-version.mjs ${nextRelease.version}",
      },
    ],
    [
      "@semantic-release/git",
      {
        assets: ["CHANGELOG.md", "node/**/package.json", "java/gradle.properties"],
        message: "chore(release): ${nextRelease.version} [skip ci]",
      },
    ],
  ],
};
