// El core carga @noble/post-quantum (ML-DSA, ML-KEM) con un `require(esm)` NATIVO, que el sandbox
// de jest no soporta. Se redirige ese `require` al de jest (con @noble transpilado a CommonJS, ver
// jest.config.cjs) solo para esos módulos; el resto de `createRequire` queda intacto.
import type * as NodeModule from "node:module";

jest.mock("node:module", () => {
  const actual = jest.requireActual<typeof NodeModule>("node:module");
  return Object.assign({}, actual, {
    createRequire: (url: string | URL) => {
      const native = actual.createRequire(url);
      const load = (id: string): unknown =>
        id.startsWith("@noble/") ? jest.requireActual(native.resolve(id)) : native(id);
      return Object.assign(load, native);
    },
  });
});
