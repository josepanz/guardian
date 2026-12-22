# Política de seguridad

guardian es un toolkit de seguridad: tomamos en serio los reportes de vulnerabilidades y agradecemos la divulgación responsable.

## Versiones soportadas

El proyecto usa una única versión semver para todo el repo (lockstep). Se da soporte de seguridad a:

| Versión                           | Soporte                               |
| --------------------------------- | ------------------------------------- |
| Última versión estable (`master`) | Correcciones de seguridad             |
| Anterior minor de la última mayor | Correcciones críticas durante 90 días |
| Prereleases (`-rc.N`, `-beta.N`)  | Sin soporte; solo para pruebas        |
| Versiones anteriores              | Sin soporte                           |

## Cómo reportar una vulnerabilidad

**No abras issues ni PR públicos con detalles de una vulnerabilidad.**

Usá el [reporte privado de GitHub](https://github.com/josepanz/guardian/security/advisories/new): pestaña **Security** del repositorio, luego **Report a vulnerability** (GitHub Security Advisories). Incluí, en lo posible:

- componente y versión afectados (paquete npm, módulo Java o imagen);
- descripción del impacto y condiciones de explotación;
- pasos o prueba de concepto mínima y reproducible;
- si el problema afecta a un vector o a una especificación de `spec/`;
- si ya hay una mitigación o un parche sugerido.

No incluyas secretos reales ni datos personales en el reporte.

## Plazos (SLA)

| Etapa                                  | Plazo objetivo                                  |
| -------------------------------------- | ----------------------------------------------- |
| Acuse de recibo                        | 3 días hábiles                                  |
| Triage y confirmación de severidad     | 7 días                                          |
| Corrección de severidad crítica o alta | 30 días                                         |
| Corrección de severidad media o baja   | 90 días                                         |
| Divulgación coordinada                 | Junto con el parche, acordada con quien reporta |

Los plazos son objetivos de un proyecto mantenido por una persona; si hace falta más tiempo se comunica en el propio advisory.

## Alcance

Dentro del alcance:

- el `auth-server` y sus endpoints (OAuth 2.1, OIDC, introspección, revocación, captcha, administración);
- las librerías `@josepanz/guardian-*` y los módulos `io.github.josepanz.guardian:*`;
- los algoritmos y formatos de `spec/` (GKD-1, GAK-1, GRS-1, GEE-1, GCT-1, GKB-1, SSS-1, GHE-1, OTP y TOKENS) y sus vectores;
- las imágenes de contenedor y los manifiestos de `deploy/`;
- fallas de fallo-cerrado, bypass de autorización (BOLA/BFLA), fugas de secretos o PII en logs, y divergencias de paridad Node/Java con impacto de seguridad.

Fuera del alcance:

- vulnerabilidades en dependencias de terceros sin un vector de explotación específico en guardian (reportarlas al proyecto upstream);
- ataques que requieren acceso físico, root en el host o control de la master key;
- denegación de servicio por fuerza bruta volumétrica contra infraestructura que no es de guardian;
- hallazgos de escáneres automáticos sin prueba de impacto;
- ingeniería social y phishing contra mantenedores o usuarios;
- configuraciones de ejemplo en `examples/` ejecutadas en modos explícitamente inseguros (`open`, `shadow`, master key por `env`).

## Divulgación y reconocimiento

Seguimos divulgación coordinada: publicamos el advisory y el parche juntos, con CVE cuando corresponda. Se reconoce públicamente a quien reporta, salvo que prefiera el anonimato.

## Pentest antes de desplegar

Quien despliega guardian puede probarlo con su propio equipo **antes** de producción: el kit en [`docs/security/pentest/`](docs/security/pentest/README.md) trae el alcance y las reglas ([ALCANCE](docs/security/pentest/ALCANCE.md)), el estado frente a OWASP ASVS 5.0 nivel 2 con evidencia del código ([CHECKLIST-ASVS-L2](docs/security/pentest/CHECKLIST-ASVS-L2.md)) y casos manuales priorizados ([PLAN-DE-PRUEBAS](docs/security/pentest/PLAN-DE-PRUEBAS.md)). El workflow `pentest.yml` corre una parte de forma automática en un entorno efímero. Es para sistemas propios; los hallazgos **en guardian** se reportan por el canal privado de arriba.

## Buenas prácticas para quien despliega guardian

- Usar un `MasterKeyProvider` respaldado por KMS o Vault; `env` es solo para desarrollo y emite un warning.
- No desactivar los kill-switches de seguridad en producción; si se hace, queda registrado en el arranque y en métricas.
- Mantener el perfil criptográfico `classic` o `hybrid` según la vida útil de los datos; ver la advertencia post-cuántica del README.
- Aplicar las actualizaciones de seguridad publicadas y suscribirse a los advisories del repositorio.
