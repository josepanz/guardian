// semantic-release en modo lockstep: una sola version para npm, Maven y las imagenes de contenedor.
// Canales: master = estable (latest), qa = release candidate -rc.N (next), develop = -beta.N (beta).
// Lo ejecuta .github/workflows/release.yml; la publicacion de artefactos corre en jobs aparte, desde
// el tag que crea este paso. En las prereleases NO se commitea nada de vuelta a la rama (develop y qa
// estan protegidas): solo se crea el tag y el GitHub Release. CHANGELOG y versiones en los manifiestos
// se escriben unicamente en el release estable, que esta deshabilitado hasta el cierre del proyecto.
const branch = process.env.GITHUB_REF_NAME ?? process.env.CI_COMMIT_BRANCH ?? "";
const stable = branch === "master" || branch === "main";

const analyzerPreset = { preset: "conventionalcommits" };

module.exports = {
  branches: [
    "master",
    { name: "qa", prerelease: "rc", channel: "next" },
    { name: "develop", prerelease: "beta", channel: "beta" },
  ],
  tagFormat: "v${version}",
  plugins: [
    ["@semantic-release/commit-analyzer", analyzerPreset],
    ["@semantic-release/release-notes-generator", analyzerPreset],
    ...(stable ? [["@semantic-release/changelog", { changelogFile: "CHANGELOG.md" }]] : []),
    [
      "@semantic-release/exec",
      {
        // Expone la version a los jobs de publicacion (GitHub Actions) y propaga el numero a los
        // dos builds (npm y Gradle) del arbol de trabajo.
        verifyReleaseCmd:
          'if [ -n "$GITHUB_OUTPUT" ]; then echo "version=${nextRelease.version}" >> "$GITHUB_OUTPUT"; echo "channel=${nextRelease.channel || \'latest\'}" >> "$GITHUB_OUTPUT"; fi',
        prepareCmd: "node scripts/set-version.mjs ${nextRelease.version}",
      },
    ],
    ...(stable
      ? [
          [
            "@semantic-release/git",
            {
              assets: [
                "CHANGELOG.md",
                "node/**/package.json",
                "java/gradle.properties",
                // Tag de las imagenes en los despliegues de ejemplo (scripts/set-version.mjs, solo estables).
                "deploy/paas/render.yaml",
                "deploy/paas/fly.toml.example",
                "deploy/docker/compose.standalone.yaml",
                "deploy/k8s/**/kustomization.yaml",
                "deploy/helm/guardian/Chart.yaml",
              ],
              message: "chore(release): ${nextRelease.version} [skip ci]",
            },
          ],
        ]
      : []),
    // Cada forja publica su propio release (las dos CI son independientes).
    process.env.GITLAB_CI === "true"
      ? "@semantic-release/gitlab"
      : [
          "@semantic-release/github",
          { successComment: false, failComment: false, releasedLabels: false },
        ],
  ],
};
