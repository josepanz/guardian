// Widget de captcha en un iframe aislado: una pagina de otro origen (localhost:5173, interceptada por
// el navegador) carga api.js del auth-server, el widget monta el iframe `frame`, resuelve el PoW y el
// token llega a la pagina por postMessage validado. El sitio lo crea el pipeline (scripts/e2e-bootstrap).
import { readFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { expect, test } from "@playwright/test";

const state = JSON.parse(readFileSync(new URL("../.state.json", import.meta.url), "utf8")) as {
  siteKey: string;
};
const PAGE = `<!doctype html><html><body>
<div id="w" class="guardian-captcha" data-sitekey="${state.siteKey}" data-action="login"></div>
<script src="http://localhost:3000/captcha/v1/api.js"></script>
</body></html>`;

// La pagina se sirve desde un servidor REAL en loopback (localhost:5173): una respuesta interceptada por
// el navegador cuenta como origen "publico" y Chrome bloquea sus pedidos al auth-server (acceso a red local).
let host: Server;
test.beforeAll(async () => {
  host = createServer((_req, res) => {
    res.writeHead(200, { "Content-Type": "text/html" }).end(PAGE);
  });
  await new Promise<void>((resolve) => host.listen(5173, "127.0.0.1", resolve));
});
test.afterAll(async () => {
  await new Promise<void>((resolve) =>
    host.close(() => {
      resolve();
    }),
  );
});

test("el widget se monta en un iframe del auth-server y entrega un token de un solo uso", async ({
  page,
}) => {
  await page.goto("http://localhost:5173/widget");
  const frame = page.locator("iframe");
  await expect(frame).toHaveCount(1);
  expect(await frame.getAttribute("src")).toContain("http://localhost:3000/captcha/v1/frame");
  // El PoW corre en un Web Worker dentro del iframe; al terminar, getResponse() devuelve el token.
  await expect
    .poll(
      () =>
        page.evaluate(() => {
          const api = (
            globalThis as unknown as { guardianCaptcha?: { getResponse(): string | undefined } }
          ).guardianCaptcha;
          return api?.getResponse() ?? "";
        }),
      { timeout: 45_000, intervals: [500] },
    )
    .toMatch(/\S{20,}/);
});

test("un origen no permitido para el sitio no obtiene el frame (404)", async ({ request }) => {
  const res = await request.get(
    `http://localhost:3000/captcha/v1/frame?sitekey=${state.siteKey}&origin=${encodeURIComponent("https://evil.example.com")}`,
  );
  expect(res.status()).toBe(404);
});
