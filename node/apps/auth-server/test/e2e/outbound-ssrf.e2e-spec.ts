// Anti-SSRF de la salida HTTP (oleada 21e, e2e sin base): destinos en la allowlist por NOMBRE pero
// con IP no pública (loopback, metadata cloud, privadas, ULA) NO se contactan —ni por el despachador
// de webhooks, ni por la prueba de endpoint— salvo excepción explícita `OUTBOUND_ALLOW_PRIVATE_CIDRS`.
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { api, seedAdminTenant, tokenFor, type AdminTenant } from "../support/admin-fixtures";
import { createTestApp, type TestApp } from "../support/app";
import { bodyOf } from "../support/http";
import { OutboundError, OutboundService } from "../../src/modules/outbound/outbound.service";
import { WebhookDispatcherService } from "../../src/modules/webhooks/webhook-dispatcher.service";

describe("anti-SSRF de la salida (e2e, sin base)", () => {
  let server: Server;
  let hits = 0;
  let port = 0;

  beforeAll(async () => {
    server = createServer((_req, res) => {
      hits += 1;
      res.statusCode = 204;
      res.end();
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    port = (server.address() as AddressInfo).port;
  });
  afterAll(async () => {
    await new Promise<void>((r) =>
      server.close(() => {
        r();
      }),
    );
  });
  beforeEach(() => {
    hits = 0;
  });

  describe("sin excepción (por defecto)", () => {
    let t: TestApp;
    let a: AdminTenant;
    let admin: ReturnType<typeof api>;
    let outbound: OutboundService;
    let dispatcher: WebhookDispatcherService;
    const tp = (): string => `/v1/admin/tenants/${a.tenant.publicId}`;
    const targets = (): string[] => [
      `http://127.0.0.1:${String(port)}/hook`,
      "http://169.254.169.254/latest/meta-data",
      "http://10.0.0.5:8080/x",
      "http://[::1]:8080/x",
      "http://[fd00::1]/x",
      "http://2130706433:8080/x",
      "http://0x7f.1:8080/x",
    ];

    beforeAll(async () => {
      t = await createTestApp({
        THROTTLE_LIMIT: "100000",
        OUTBOUND_ALLOW_PRIVATE_CIDRS: "",
        OUTBOUND_ALLOWED_HOSTS: [
          `127.0.0.1:${String(port)}`,
          "169.254.169.254",
          "10.0.0.5:8080",
          "hooks.example.com",
        ].join(","),
      });
      a = await seedAdminTenant(t, "alfa");
      admin = api(t, await tokenFor(t, a.admin, a.tenant));
      outbound = t.app.get(OutboundService);
      dispatcher = t.app.get(WebhookDispatcherService);
    });
    afterAll(async () => {
      await t.app.close();
    });

    it("OutboundService.request rechaza cada destino interno sin abrir conexión", async () => {
      for (const url of targets()) {
        await expect(
          outbound.request(url, { skipAllowlist: true, purpose: "webhook" }),
          url,
        ).rejects.toMatchObject({
          code: "DESTINATION_NOT_ALLOWED",
        });
      }
      expect(hits).toBe(0);
    });

    it("localhost y *.internal se rechazan por nombre aunque estén en la allowlist", async () => {
      for (const url of ["http://localhost:8080/", "https://metadata.google.internal/x"]) {
        await expect(
          outbound.request(url, { skipAllowlist: true, purpose: "webhook" }),
        ).rejects.toBeInstanceOf(OutboundError);
      }
    });

    it("crear o editar un webhook con IP literal no pública o host interno: 422 url", async () => {
      for (const url of [
        `http://127.0.0.1:${String(port)}/hook`,
        "http://169.254.169.254/latest",
        "http://[::1]:8080/x",
        "http://localhost:8080/x",
      ]) {
        const r = await admin
          .post(`${tp()}/webhooks`, { name: "x", url, events: ["user.created"] })
          .expect(422);
        expect(bodyOf(r).reasons, url).toEqual([
          expect.stringMatching(/^url\.(scheme|host|destination)$/),
        ]);
      }
    });

    it("despachador y prueba de endpoint: entrega fallida con código genérico, sin tocar el destino", async () => {
      // IPv6 no entra en la allowlist (formato host:puerto): se cubre arriba con `skipAllowlist`.
      const viaAllowlist = [
        `http://127.0.0.1:${String(port)}/hook`,
        `http://0x7f.1:${String(port)}/x`,
        "http://169.254.169.254/latest/meta-data",
        "http://10.0.0.5:8080/x",
      ];
      for (const url of viaAllowlist) {
        t.prisma.webhookEndpoint.rows.length = 0;
        t.prisma.webhookDelivery.rows.length = 0;
        t.prisma.webhookEvent.rows.length = 0;
        const created = bodyOf(
          await admin
            .post(`${tp()}/webhooks`, {
              name: "n",
              url: "https://hooks.example.com/in",
              events: ["user.created"],
            })
            .expect(201),
        );
        // Fila "heredada": la URL se guardó antes del chequeo temprano. La conexión sigue protegida.
        const row = t.prisma.webhookEndpoint.rows[0];
        if (row === undefined) throw new Error("sin endpoint");
        row.url = url;
        const test = await admin.post(`${tp()}/webhooks/${String(created.id)}/test`).expect(202);
        expect(test.status).toBe(202);
        const summary = await dispatcher.runOnce();
        expect(summary, url).toMatchObject({ failed: 1 });
        const delivery = t.prisma.webhookDelivery.rows[0];
        expect(delivery, url).toMatchObject({
          status: "failed",
          lastError: "DESTINATION_NOT_ALLOWED",
        });
        expect(JSON.stringify(delivery)).not.toMatch(/127\.0\.0\.1:\d+|169\.254/);
      }
      expect(hits).toBe(0);
    });
  });

  describe("con excepción explícita", () => {
    let t: TestApp;
    afterEach(async () => {
      await t.app.close();
    });

    it("el loopback habilitado por CIDR sí se contacta", async () => {
      t = await createTestApp({
        OUTBOUND_ALLOW_PRIVATE_CIDRS: "127.0.0.0/8",
        OUTBOUND_ALLOWED_HOSTS: `127.0.0.1:${String(port)}`,
      });
      const res = await t.app
        .get(OutboundService)
        .request(`http://127.0.0.1:${String(port)}/ok`, { purpose: "webhook" });
      expect(res.status).toBe(204);
      expect(hits).toBe(1);
    });

    it("un CIDR que no cubre el destino no lo habilita", async () => {
      t = await createTestApp({
        OUTBOUND_ALLOW_PRIVATE_CIDRS: "10.0.0.0/8",
        OUTBOUND_ALLOWED_HOSTS: `127.0.0.1:${String(port)}`,
      });
      await expect(
        t.app
          .get(OutboundService)
          .request(`http://127.0.0.1:${String(port)}/ok`, { purpose: "webhook" }),
      ).rejects.toMatchObject({ code: "DESTINATION_NOT_ALLOWED" });
      expect(hits).toBe(0);
    });
  });
});
