# Chart de Helm de guardian

Despliega guardian en cualquier Kubernetes (k3s, Rancher, RKE2, EKS, GKE, AKS, kind). Guía completa, con k3s y Rancher: [`docs/guide/01-instalacion.md`](../../../docs/guide/01-instalacion.md), sección «Kubernetes con Helm».

- **Dos topologías.** `split`: auth-server, login-ui y admin-console (tres hosts), migración como Job hook, CronJobs de mantenimiento y HPA opcional. `standalone`: una sola imagen (`guardian-standalone`) que sirve también las dos UIs y migra al arrancar.
- **Versión.** `version` y `appVersion` (Chart.yaml) las mantiene `scripts/set-version.mjs` en cada release estable. El tag de imagen por defecto es `appVersion`; `latest` se rechaza.
- **Seguro por defecto.** Usuario no root, `readOnlyRootFilesystem`, sin capabilities, seccomp `RuntimeDefault`, `requests` y `limits` en todo, master key por archivo, `TRUSTED_PROXIES` vacío (no se confía en `X-Forwarded-For` hasta que lo midas).
- **Falla temprano.** `helm template` y `helm install` fallan con un mensaje claro si falta una URL https, el Secret, el correo, si hay más de una réplica sin Redis, si la master key va por `env` sin `masterKey.allowEnvInProduction`, o si en `split` los tres hosts se repiten. `values.schema.json` valida tipos y rechaza claves desconocidas.

## Instalar

El chart se instala desde un checkout del repo (todavía no se publica en un registro OCI):

```bash
helm install guardian deploy/helm/guardian -n guardian --create-namespace -f values.yaml --wait --timeout 8m
helm upgrade guardian deploy/helm/guardian -n guardian -f values.yaml
```

`values.yaml` mínimo (standalone) y el paso a paso del Secret: guía 01. Valores de ejemplo para cada caso: [`ci/`](ci/) (`split-values.yaml`, `standalone-values.yaml`, `split-hpa-external-values.yaml`, `kind-values.yaml`).

## Values principales

| Clave                                                                          | Default                         | Qué hace                                                                                                                   |
| ------------------------------------------------------------------------------ | ------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| `topology`                                                                     | `split`                         | `split` o `standalone`                                                                                                     |
| `image.registry`, `image.tag`                                                  | `ghcr.io`, vacío (= appVersion) | Registro y tag global; cada componente tiene `image.repository`, `tag` y `digest` propios                                  |
| `config.issuerUrl`, `loginUiUrl`, `adminConsoleUrl`                            | obligatorias                    | https sin barra final. En `split`, tres hosts distintos; en `standalone`, la misma URL. De ahí salen los hosts del ingress |
| `config.trustedProxies`                                                        | vacío                           | IP/CIDR del proxy delante (guía 03, cap. 3.20). Nunca `0.0.0.0/0`                                                          |
| `config.notify.*`                                                              | SMS `none`, email `smtp`        | `emailFrom` y `smtp.host` obligatorios con `smtp`                                                                          |
| `config.extraEnv`                                                              | `{}`                            | Variables no secretas adicionales                                                                                          |
| `secrets.existingSecret` > `secrets.externalSecret` > `secrets.create`         | ninguna                         | Fuente de secretos por prioridad. `create` es solo para pruebas y lo avisa                                                 |
| `masterKey.provider`                                                           | `file`                          | `file` (Secret montado), `db` (KEK por archivo) o `env` (exige `allowEnvInProduction`)                                     |
| `redis.enabled`                                                                | `false`                         | `true` si el Secret trae `GUARDIAN_REDIS_URL`. **Obligatorio con más de una réplica**                                      |
| `migration.*`                                                                  | Job hook habilitado             | Solo `split`. `databaseUrlKey` permite usar una conexión directa (`MIGRATE_DATABASE_URL`)                                  |
| `standalone.migrateOnStart`                                                    | `true`                          | Migra al arrancar (con advisory lock)                                                                                      |
| `seed.*`                                                                       | apagado                         | Primer administrador: hook post-install (`split`) o `SEED_ON_START` (`standalone`)                                         |
| `authServer.autoscaling.*`                                                     | apagado                         | HPA (solo `split`); con HPA, `redis.enabled=true`                                                                          |
| `ingress.enabled`, `ingress.className`, `ingress.annotations`, `ingress.tls.*` | apagado, clase del cluster      | `traefik` en k3s, `nginx`, etc.                                                                                            |
| `networkPolicy.*`                                                              | apagado                         | Políticas solo para los pods del release                                                                                   |
| `pdb.*`, `scheduling.*`, `podAnnotations`                                      | PDB si hay >1 réplica           | Disponibilidad y ubicación de los pods                                                                                     |

## Validar el chart

```bash
helm lint deploy/helm/guardian --strict -f deploy/helm/guardian/ci/split-values.yaml
helm template t deploy/helm/guardian -f deploy/helm/guardian/ci/standalone-values.yaml | kubeconform -strict -kubernetes-version 1.35.0 -ignore-missing-schemas -
```

El workflow `ci-deploy` hace esto sobre las dos topologías y los overlays de kustomize, comprueba que las configuraciones inseguras fallan, e instala el chart standalone en kind con Postgres para esperar `/health/ready` y la discovery OIDC.

## Notas

- Los hooks (`pre-install`, `pre-upgrade`) usan el ServiceAccount `default` (sin token): el del chart todavía no existe. En `split` el Secret de `create` y el `ExternalSecret` son hooks con peso `-10` y `helm uninstall` no los borra.
- `kubeVersion: >=1.27.0-0`; la CI valida contra los esquemas de 1.35.
