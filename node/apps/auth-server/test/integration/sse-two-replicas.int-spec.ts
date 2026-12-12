// Push SSE ENTRE RÉPLICAS vía Redis pub/sub. Dos aplicaciones completas (dos "pods") comparten la base y
// Redis. Un validador abre el stream de revocaciones en la réplica B; el administrador revoca en la A.
// B nunca vio el evento por su camino local: solo puede llegarle por Redis. Latencia < 2 s.
import type { AddressInfo } from "node:net";
import {
  basicAuth,
  createClient,
  seedApiWorld,
  type ApiWorld,
} from "../support/api-client-fixtures";
import { createTestApp, REAL_DB, type TestApp } from "../support/app";
import { SseClient } from "../support/sse-client";

const baseOf = (t: TestApp): string =>
  `http://127.0.0.1:${String((t.app.getHttpServer().address() as AddressInfo).port)}`;

describe.skipIf(!REAL_DB || process.env.TEST_REDIS_URL === undefined)(
  "feed de revocaciones entre 2 réplicas (Redis pub/sub)",
  () => {
    let a: TestApp;
    let b: TestApp;
    let w: ApiWorld;

    beforeAll(async () => {
      a = await createTestApp({ THROTTLE_LIMIT: "100000" });
      b = await createTestApp({ THROTTLE_LIMIT: "100000" }, [], { reset: false });
      w = await seedApiWorld(a);
      await a.app.listen(0, "127.0.0.1");
      await b.app.listen(0, "127.0.0.1");
    });
    afterAll(async () => {
      await b.app.close();
      await a.app.close();
    });

    it("una revocación hecha en la réplica A llega por SSE a un validador conectado a B", async () => {
      const validator = await createClient(w, {
        name: "validador",
        allowedAuthModes: ["basic"],
        scopes: ["credentials:read"],
      });
      const victim = await createClient(w, { allowedAuthModes: ["api_key"], scopes: ["a:read"] });
      const sse = new SseClient(`${baseOf(b)}/v1/credentials/revocations/stream`, {
        Authorization: basicAuth(validator.clientId, String(validator.secret)),
      });
      try {
        await sse.connected;
        expect(sse.statusCode).toBe(200);
        const t0 = Date.now();
        await w.admin
          .post(`${w.base}/api-clients/${victim.id}/credentials/${String(victim.kid)}/revoke`, {
            reason: "filtrada",
          })
          .expect(204);
        const event = await sse.waitFor((e) => e.event === "revocation", 2000);
        expect(event.receivedAt - t0).toBeLessThan(2000);
        expect(event.data).toMatchObject({
          type: "credential.revoked",
          clientId: victim.clientId,
          kid: victim.kid,
        });
      } finally {
        sse.close();
      }
    });
  },
);
