# Regla: infraestructura (Docker, Kubernetes y CI/CD)

Se implementa en la oleada 11; estas reglas valen desde ya para todo cambio.

## Docker (`deploy/docker/auth-server.Dockerfile`)

- Multi-stage `deps` -> `build` -> `prune` -> `runtime`.
- `pnpm fetch` y `pnpm install --offline --frozen-lockfile` con caché de BuildKit (`--mount=type=cache`); `pnpm deploy --prod` para aislar la app.
- Runtime `gcr.io/distroless/nodejs24-debian12:nonroot` (Node 24.24.0, fijado por digest; o alpine con usuario no-root, configurable).
- `prisma generate` en build; **migraciones como Job separado**, nunca en el arranque.
- Labels OCI, `HEALTHCHECK`, compatible con filesystem de solo lectura, `.dockerignore` estricto.
- Tags por versión y por SHA; **nunca `latest` en prod**. Imágenes base fijadas por versión (idealmente digest).
- Ejemplos Java: layered jar y runtime `jlink` mínimo en la línea 17/21.
- `docker-compose.yml`: postgres, redis, mailpit, auth-server, `migrate` (one-shot) y admin-console; perfiles `core` y `full`.

## Kubernetes (`deploy/k8s`, kustomize)

- `base`: Deployment, Service, ConfigMap, ServiceAccount, HPA (CPU y memoria), PDB, NetworkPolicy (default-deny con egress a DB, Redis y SMTP), Job de migraciones y CronJobs (purga y retiro de master keys). Overlays `dev`, `qa` y `prod`.
- `securityContext` restringido: `runAsNonRoot`, `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false`, `drop: [ALL]`, `seccompProfile: RuntimeDefault`.
- **Requests y limits obligatorios**; probes liveness, readiness y startup; `topologySpreadConstraints`; HPA en lugar de escalado manual.
- Secretos: nunca en el repo. Ejemplos con ExternalSecrets y Vault comentados, más `secret.example.yaml` con valores falsos.
- Ingress con cert-manager (comentado) y, donde se pueda, grupo TLS híbrido `X25519MLKEM768`.

## CI/CD

- **GitHub Actions** (`.github/workflows/`) y **GitLab CI** (`.gitlab-ci.yml` más `ci/gitlab/*.yml`) con las mismas etapas `lint -> test -> build -> security -> release -> deploy`. **Ninguna depende de la otra.**
- Fail fast: lint antes de build; caché de pnpm, Gradle y capas Docker; `paths` o `rules:changes` por área.
- Matrices: Node 22 y 24, siempre en la última versión de seguridad de cada línea; JDK 8/11/17/18/21 según la tabla de compatibilidad.
- Seguridad: CodeQL, Semgrep, gitleaks (con regla del prefijo GAK-1), OWASP Dependency-Check, `pnpm audit`, Trivy, Scorecard y dependency-review.
- Release: semantic-release lockstep, publicación en GitHub Packages (npm y Maven) y en el registry de contenedores, SBOM CycloneDX, firma cosign keyless y attestation de provenance.
- Deploy: solo si existe el secreto `KUBE_CONFIG_B64`; si no, se omite sin fallar.
- Acciones fijadas por versión mayor o SHA; permisos mínimos por job (`permissions:`); sin secretos en logs.

## Observabilidad

Logs estructurados sin PII, `traceId`, OpenTelemetry, health `/health/live` y `/health/ready`, y métricas por kill-switch activo.
