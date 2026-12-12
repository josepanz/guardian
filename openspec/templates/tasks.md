# Tareas: <título>

Marcar cada tarea al completarla. Orden sugerido: test, implementación, paridad, documentación, DoD.

- [ ] 1. Rama `feature/<slug>` desde `develop`.
- [ ] 2. Test rojo del caso feliz _(criterio: falla por la razón correcta)_.
- [ ] 3. Tests rojos de bordes y negativos de seguridad.
- [ ] 4. Implementación mínima en `<módulo>` _(criterio: tests en verde)_.
- [ ] 5. Paridad: spec, generador, vectores, Node y Java _(solo si cambia un algoritmo)_.
- [ ] 6. Refactor y comentario de cabecera del patrón.
- [ ] 7. Documentación (`docs/`, README del paquete, variables de entorno).
- [ ] 8. DoD: lint, build y test de Node; `./gradlew build --max-workers=2` de Java.
- [ ] 9. `security-review` y `code-review` sobre el diff.
- [ ] 10. Commits conventional en español, sin trailers; PR a `develop`.
