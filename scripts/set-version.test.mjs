// Prueba de scripts/set-version.mjs sobre una copia minima del arbol (SET_VERSION_ROOT).
// Uso: node --test scripts/set-version.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const script = join(dirname(fileURLToPath(import.meta.url)), "set-version.mjs");

function fixture() {
  const root = mkdtempSync(join(tmpdir(), "setver-"));
  const put = (rel, text) => {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), text);
  };
  put("node/apps/a/package.json", '{\n  "name": "a",\n  "version": "1.0.0"\n}\n');
  put("java/gradle.properties", "group=x\nversion=1.0.0\n");
  put("deploy/paas/render.yaml", "      url: ghcr.io/josepanz/guardian-standalone:1.0.0\n");
  put("deploy/paas/fly.toml.example", '  image = "ghcr.io/josepanz/guardian-standalone:1.0.0"\n');
  put(
    "deploy/docker/compose.standalone.yaml",
    "    image: ghcr.io/josepanz/guardian-standalone:1.0.0\n    mem_limit: 512m\n",
  );
  put(
    "deploy/k8s/base/kustomization.yaml",
    "    newTag: 0.0.0 # guardian-auth-server\n    name: ghcr.io/josepanz/guardian-login-ui\n",
  );
  put(
    "deploy/k8s/overlays/prod/kustomization.yaml",
    "    newTag: 0.0.0-set-by-deploy # guardian-auth-server\n    newTag: beta # guardian-login-ui\n",
  );
  put(
    "deploy/helm/guardian/Chart.yaml",
    '# version y appVersion los mantiene set-version\nversion: 1.0.0\nappVersion: "1.0.0"\nkubeVersion: ">=1.27.0-0"\n',
  );
  return { root, read: (rel) => readFileSync(join(root, rel), "utf8") };
}

const run = (root, version) =>
  execFileSync("node", [script, version], { env: { ...process.env, SET_VERSION_ROOT: root } });

test("estable: reescribe el tag de imagen y solo los tags x.y.z", () => {
  const f = fixture();
  try {
    run(f.root, "1.11.0");
    assert.match(f.read("deploy/paas/render.yaml"), /guardian-standalone:1\.11\.0\n$/);
    assert.match(f.read("deploy/paas/fly.toml.example"), /guardian-standalone:1\.11\.0"\n$/);
    assert.match(
      f.read("deploy/docker/compose.standalone.yaml"),
      /guardian-standalone:1\.11\.0\n    mem_limit: 512m\n$/,
    );
    assert.match(
      f.read("deploy/k8s/base/kustomization.yaml"),
      /newTag: 1\.11\.0 # guardian-auth-server/,
    );
    const prod = f.read("deploy/k8s/overlays/prod/kustomization.yaml");
    assert.match(prod, /newTag: 0\.0\.0-set-by-deploy # /);
    assert.match(prod, /newTag: beta # /);
    assert.match(f.read("java/gradle.properties"), /^version=1\.11\.0$/m);
    const chart = f.read("deploy/helm/guardian/Chart.yaml");
    assert.match(chart, /^version: 1\.11\.0$/m);
    assert.match(chart, /^appVersion: "1\.11\.0"$/m);
    assert.match(chart, /^kubeVersion: ">=1\.27\.0-0"$/m);
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

test("prerelease: no toca los tags de imagen", () => {
  const f = fixture();
  try {
    run(f.root, "1.11.0-rc.1");
    assert.match(f.read("deploy/paas/render.yaml"), /:1\.0\.0\n$/);
    assert.match(f.read("deploy/docker/compose.standalone.yaml"), /:1\.0\.0\n/);
    assert.match(f.read("deploy/k8s/base/kustomization.yaml"), /newTag: 0\.0\.0 #/);
    assert.match(f.read("java/gradle.properties"), /^version=1\.11\.0-rc\.1$/m);
    const chart = f.read("deploy/helm/guardian/Chart.yaml");
    assert.match(chart, /^version: 1\.0\.0$/m);
    assert.match(chart, /^appVersion: "1\.0\.0"$/m);
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});
