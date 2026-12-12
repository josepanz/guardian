# Regla: TypeScript

## Configuración

- `strict`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes` y `verbatimModuleSyntax` activos (ver `node/tsconfig.base.json`). No se relajan por paquete.
- ESM de origen (`"type": "module"`); las librerías publican **dual ESM/CJS** con tsup y `exports` condicionales con tipos. El `auth-server` compila a CommonJS por compatibilidad con NestJS (sus tests corren en vitest con SWC); es la única excepción documentada.
- Node `^22.24.0 || >=24.24.0` en todo el monorepo; `@types/node` queda en `^22` (el mínimo soportado) para que nadie use APIs exclusivas de 24. Target `es2023` / `node22`.
- Imports relativos con extensión `.js` en las librerías ESM.

## Tipado

- **Prohibido `any`** (`@typescript-eslint/no-explicit-any` en error). Usar `unknown` y estrechar con type guards o validación.
- Prohibido `as` para silenciar errores; permitido solo tras una verificación real, con comentario.
- Entradas externas (HTTP, JWT, JSON de vectores, env) se validan en el borde: `class-validator` con `whitelist` y `forbidNonWhitelisted` en el server.
- Tipos nominales para material sensible cuando ayude (`type KeyBytes = Uint8Array & { readonly __brand: "key" }`); nunca `string` para claves en el core.
- Uniones discriminadas para resultados; no devolver `null` ambiguo.

## Estilo

- Prettier (config en la raíz) y ESLint flat (`node/eslint.config.mjs`). `console.*` prohibido: usar el logger inyectado.
- `import type` para tipos (`consistent-type-imports`).
- Funciones puras en el core; efectos (reloj, RNG, red) inyectados para poder testear con vectores.
- Buffers: `Uint8Array`/`Buffer`; limpiar material sensible con `fill(0)` al terminar, de forma best-effort.
- `toJSON` y `toString` de objetos con claves se sobrescriben para enmascarar.

## Exports

- Cada paquete expone solo lo de `src/index.ts`. Nada de deep imports documentados.
- Cambiar un export público es un cambio incompatible: conventional commit con `!` o `BREAKING CHANGE`.
