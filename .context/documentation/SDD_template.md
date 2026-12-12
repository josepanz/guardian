# SDD — <título del cambio>

> Plantilla de documento de diseño (Specification-Driven Design) de guardian. Copiar a `openspec/changes/<slug>/design.md` o a `docs/` y completar. Borrar las instrucciones en cursiva.

| Campo          | Valor                                            |
| -------------- | ------------------------------------------------ |
| Estado         | borrador / en revisión / aprobado / implementado |
| Autor          |                                                  |
| Fecha          | AAAA-MM-DD                                       |
| Oleada o issue |                                                  |
| Áreas          | spec / node / java / auth-server / deploy        |

## 1. Contexto y problema

_Qué situación motiva el cambio y qué falla o falta hoy. Enlazar el WORKPLAN o la spec afectada._

## 2. Objetivos y no objetivos

- **Objetivos:** _resultados verificables._
- **No objetivos:** _lo que explícitamente no se hace._

## 3. Diseño propuesto

_Descripción técnica. Diagramas en texto o Mermaid. Interfaces y contratos (tipos TS, firmas Java, endpoints, formato de bytes)._

### 3.1 Impacto en capas

_Qué módulos cambian y qué dependencias nuevas aparecen (justificarlas)._

### 3.2 Seguridad

_Amenazas (STRIDE) relevantes, controles, fallo cerrado, datos sensibles y su cifrado. Si hay criptografía: confirmar que solo usa primitivas estándar._

### 3.3 Paridad y vectores

_Piezas afectadas: spec, generador, vectores, Node, Java. Vectores nuevos (positivos, bordes y negativos)._

### 3.4 Compatibilidad

_Versiones de Node y de Java (`--release`), compatibilidad hacia atrás, migraciones de datos (expand y contract), versionado de formatos._

### 3.5 Operación

_Configuración y variables de entorno nuevas, métricas, logs (sin PII), despliegue y reversión._

## 4. Alternativas consideradas

| Alternativa | Ventajas | Desventajas | Motivo del descarte |
| ----------- | -------- | ----------- | ------------------- |

## 5. Plan de pruebas

_Unitarias con vectores, negativos de seguridad, fallo cerrado, concurrencia, integración y e2e. Cobertura esperada._

## 6. Plan de entrega

_Tareas ordenadas, ramas y PR, criterio de aceptación de cada una._

## 7. Riesgos y preguntas abiertas

| Riesgo o pregunta | Impacto | Mitigación o responsable |
| ----------------- | ------- | ------------------------ |

## 8. Decisión

_Resultado de la revisión, fecha y quién aprobó._
