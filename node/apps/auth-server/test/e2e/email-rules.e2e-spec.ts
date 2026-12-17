// Reglas de email como servicio (oleada 15a), e2e sin base: administración de rulesets y reglas
// (alta, filtros, estado, modo con inversión, copia, borrado y restore, versión), probar con traza y
// regla borrador, validar patrón, importar (dry run, duplicados, errores, todo-o-nada) y exportar con
// protección contra inyección de fórmulas; y la API de evaluación para otros sistemas (scope
// `email-rules:evaluate`, aislamiento por tenant, suspendido, malformado, caché).
import { api, assign, makeRole, makeUser, tokenFor } from "../support/admin-fixtures";
import {
  basicAuth,
  call,
  createClient,
  seedApiWorld,
  type ApiWorld,
  type CreatedClient,
} from "../support/api-client-fixtures";
import { createTestApp, type TestApp } from "../support/app";
import { asObject, bodyOf, type JsonObject } from "../support/http";

const list = (v: unknown): JsonObject[] => (Array.isArray(v) ? (v as unknown[]).map(asObject) : []);

describe("reglas de email (e2e, sin base)", () => {
  let t: TestApp;
  let w: ApiWorld;
  let other: ApiWorld;
  let evaluator: CreatedClient;
  let evaluatorB: CreatedClient;
  let noScope: CreatedClient;
  let noScopeWithEvaluate: CreatedClient;
  const rs = (code = ""): string => `${w.base}/email-rulesets${code === "" ? "" : `/${code}`}`;
  const rules = (code: string, tail = ""): string => `${rs(code)}/rules${tail}`;

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "100000", TRUSTED_PROXIES: "127.0.0.1" });
    w = await seedApiWorld(t, "alfa");
    other = await seedApiWorld(t, "beta");
    evaluator = await createClient(w, {
      name: "sistema-a",
      allowedAuthModes: ["basic"],
      scopes: ["email-rules:evaluate"],
    });
    noScope = await createClient(w, {
      name: "sin-scope",
      allowedAuthModes: ["basic"],
      scopes: ["reports:read"],
    });
    noScopeWithEvaluate = await createClient(w, {
      name: "sistema-c",
      allowedAuthModes: ["basic"],
      scopes: ["email-rules:evaluate"],
    });
    evaluatorB = await createClient(other, {
      name: "sistema-b",
      allowedAuthModes: ["basic"],
      scopes: ["email-rules:evaluate"],
    });
  });
  afterAll(async () => {
    await t.app.close();
  });
  beforeEach(async () => {
    await w.refresh();
    await other.refresh();
  });

  const create = async (code: string, body: Record<string, unknown> = {}) =>
    bodyOf(await w.admin.post(rs(), { code, name: `Ruleset ${code}`, ...body }).expect(201));
  const addRule = async (code: string, body: Record<string, unknown>) =>
    bodyOf(await w.admin.post(rules(code), { effect: "allow", ...body }).expect(201));
  const evaluate = (
    who: CreatedClient,
    ruleset: string,
    email: string,
    headers: Record<string, string> = {},
  ) =>
    call(
      t,
      "post",
      "/v1/email-rules/evaluate",
      { headers: { Authorization: basicAuth(who.clientId, String(who.secret)), ...headers } },
      JSON.stringify({ ruleset, email }),
    );

  describe("administración de rulesets", () => {
    it("alta, duplicado, código inválido, detalle y aislamiento por tenant", async () => {
      const created = await create("alta-demo", { description: "d", mode: "denylist" });
      expect(created).toMatchObject({
        code: "alta-demo",
        mode: "denylist",
        status: "active",
        version: 1,
        ruleCount: 0,
      });
      await w.admin.post(rs(), { code: "alta-demo", name: "otra" }).expect(409);
      for (const code of ["Mayus", "con_guion", "-x", "x-", "a--b"]) {
        await w.admin.post(rs(), { code, name: "x" }).expect(400);
      }
      expect(bodyOf(await w.admin.get(rs("alta-demo")).expect(200)).ineffective).toEqual([]);
      await other.admin.get(rs("alta-demo").replace(w.base, other.base)).expect(404);
      await other.admin
        .patch(rs("alta-demo").replace(w.base, other.base), { name: "robo" })
        .expect(404);
      const row = t.prisma.auditEvent.rows.find((r) => r.action === "admin.email-rulesets.create");
      expect(row).toBeDefined();
    });

    it("listado con búsqueda, estado, modo y cantidad de reglas", async () => {
      await create("lst-a", { name: "Clientes VIP" });
      await create("lst-b", { mode: "denylist" });
      await addRule("lst-a", { target: "domain", operator: "equals", pattern: "example.com" });
      await addRule("lst-a", {
        target: "domain",
        operator: "equals",
        pattern: "example.org",
        active: false,
      });
      const all = list(bodyOf(await w.admin.get(rs()).expect(200)).items);
      const a = all.find((r) => r.code === "lst-a");
      expect(a).toMatchObject({ ruleCount: 2, activeRuleCount: 1 });
      const byName = list(bodyOf(await w.admin.get(`${rs()}?q=vip`).expect(200)).items);
      expect(byName.map((r) => r.code)).toEqual(["lst-a"]);
      const byMode = list(bodyOf(await w.admin.get(`${rs()}?mode=denylist`).expect(200)).items);
      expect(byMode.every((r) => r.mode === "denylist")).toBe(true);
      await w.admin.patch(rs("lst-b"), { status: "suspended" }).expect(200);
      const susp = list(bodyOf(await w.admin.get(`${rs()}?status=suspended`).expect(200)).items);
      expect(susp.map((r) => r.code)).toEqual(["lst-b"]);
      await w.admin.get(`${rs()}?mode=otro`).expect(400);
    });

    it("la versión sube con cada cambio del ruleset o de sus reglas", async () => {
      await create("ver-demo");
      const v = async (): Promise<number> =>
        Number(bodyOf(await w.admin.get(rs("ver-demo")).expect(200)).version);
      expect(await v()).toBe(1);
      const r = await addRule("ver-demo", {
        target: "domain",
        operator: "equals",
        pattern: "example.com",
      });
      expect(await v()).toBe(2);
      await w.admin.patch(rules("ver-demo", `/${String(r.id)}`), { priority: 5 }).expect(200);
      expect(await v()).toBe(3);
      await w.admin.patch(rs("ver-demo"), { name: "Nuevo nombre" }).expect(200);
      expect(await v()).toBe(4);
      await w.admin.delete(rules("ver-demo", `/${String(r.id)}`)).expect(204);
      expect(await v()).toBe(5);
    });

    it("borrado lógico y restore (409 si el code ya lo ocupa otro vivo)", async () => {
      await create("del-demo");
      await w.admin.delete(rs("del-demo")).expect(204);
      await w.admin.get(rs("del-demo")).expect(404);
      await evaluate(evaluator, "del-demo", "a@example.com").expect(404);
      await create("del-demo", { name: "reutiliza el code" });
      await w.admin.post(`${rs("del-demo")}/restore`).expect(409); // el vivo ocupa el code
      await w.admin.delete(rs("del-demo")).expect(204);
      const restored = bodyOf(await w.admin.post(`${rs("del-demo")}/restore`).expect(200));
      expect(restored.status).toBe("active");
    });

    it("sin permiso 403; con email-rules:read solo lee", async () => {
      const role = await makeRole(t, w.adminTenant.tenant.id, "lector-email", ["email-rules:read"]);
      const user = await makeUser(t, w.adminTenant.tenant.id, "lector@alfa.example.com");
      await assign(t, w.adminTenant.tenant.id, user.id, role.id);
      const reader = api(t, await tokenFor(t, user, w.adminTenant.tenant));
      await reader.get(rs()).expect(200);
      await reader.post(rs(), { code: "no-puede", name: "x" }).expect(403);
      const nobody = await makeUser(t, w.adminTenant.tenant.id, "nadie@alfa.example.com");
      await api(t, await tokenFor(t, nobody, w.adminTenant.tenant))
        .get(rs())
        .expect(403);
    });
  });

  describe("reglas", () => {
    it("alta, normalización, duplicado, validaciones y filtros", async () => {
      await create("reg-demo");
      const r = await addRule("reg-demo", {
        target: "domain",
        operator: "equals",
        pattern: "Bücher.Example.",
        matchSubdomains: true,
        description: "libros",
      });
      expect(r).toMatchObject({
        pattern: "xn--bcher-kva.example",
        priority: 100,
        status: "active",
      });
      await w.admin
        .post(rules("reg-demo"), {
          target: "domain",
          operator: "equals",
          pattern: "XN--BCHER-KVA.example",
          effect: "deny",
        })
        .expect(409); // mismo (target, operator, lower(pattern))
      const bad = [
        { target: "domain", operator: "regex", pattern: "(a+)\\1", effect: "allow" },
        {
          target: "domain",
          operator: "suffix",
          pattern: "x.com",
          effect: "allow",
          matchSubdomains: true,
        },
        { target: "email", operator: "equals", pattern: "no-es-email", effect: "allow" },
        {
          target: "domain",
          operator: "equals",
          pattern: "x.com",
          effect: "allow",
          validFrom: "2026-02-01T00:00:00Z",
          validUntil: "2026-01-01T00:00:00Z",
        },
      ];
      for (const body of bad) {
        const res = await w.admin.post(rules("reg-demo"), body).expect(422);
        expect(bodyOf(res).code).toBe("EMAIL_RULE_INVALID");
      }
      await w.admin
        .post(rules("reg-demo"), {
          target: "domain",
          operator: "equals",
          pattern: "x.com",
          effect: "allow",
          priority: 100_001,
        })
        .expect(400);
      await addRule("reg-demo", {
        target: "email",
        operator: "glob",
        pattern: "*@example.org",
        effect: "deny",
      });
      const byEffect = bodyOf(await w.admin.get(`${rules("reg-demo")}?effect=deny`).expect(200));
      expect(byEffect.total).toBe(1);
      const byQ = bodyOf(await w.admin.get(`${rules("reg-demo")}?q=LIBROS`).expect(200));
      expect(list(byQ.items)).toHaveLength(1);
    });

    it("editar, desactivar, borrar y restaurar una regla (vuelve inactiva)", async () => {
      await create("ed-demo");
      const r = await addRule("ed-demo", {
        target: "domain",
        operator: "equals",
        pattern: "example.com",
      });
      const id = String(r.id);
      expect(
        bodyOf(await w.admin.patch(rules("ed-demo", `/${id}`), { active: false }).expect(200))
          .status,
      ).toBe("inactive");
      await w.admin
        .patch(rules("ed-demo", `/${id}`), { pattern: "(", operator: "regex" })
        .expect(422);
      await w.admin.delete(rules("ed-demo", `/${id}`)).expect(204);
      await w.admin.delete(rules("ed-demo", `/${id}`)).expect(404);
      const back = bodyOf(await w.admin.post(rules("ed-demo", `/${id}/restore`)).expect(200));
      expect(back).toMatchObject({ active: false, status: "inactive" });
      await w.admin.post(rules("ed-demo", `/${id}/restore`)).expect(409);
    });

    it("detecta reglas sin efecto y las expone en el ruleset y en cada regla", async () => {
      await create("ne-demo");
      const wide = await addRule("ne-demo", {
        target: "domain",
        operator: "suffix",
        pattern: "example.com",
        priority: 1,
      });
      const narrow = await addRule("ne-demo", {
        target: "domain",
        operator: "equals",
        pattern: "mail.example.com",
        priority: 2,
      });
      const useless = await addRule("ne-demo", {
        target: "domain",
        operator: "equals",
        pattern: "spam.example",
        effect: "deny",
        priority: 3,
      });
      const detail = bodyOf(await w.admin.get(rs("ne-demo")).expect(200));
      expect(list(detail.ineffective)).toEqual([
        { ruleId: narrow.id, reason: "shadowed", shadowedBy: wide.id },
        { ruleId: useless.id, reason: "default-effect" },
      ]);
      const items = list(bodyOf(await w.admin.get(rules("ne-demo")).expect(200)).items);
      expect(items.find((r) => r.id === wide.id)?.noEffect).toBeNull();
      expect(items.find((r) => r.id === useless.id)?.noEffect).toEqual({
        reason: "default-effect",
      });
    });

    it("cambio de modo: sin invertir cambia el resultado; con invertEffects lo conserva", async () => {
      await create("md-demo");
      await addRule("md-demo", { target: "domain", operator: "equals", pattern: "example.com" });
      await addRule("md-demo", {
        target: "email",
        operator: "equals",
        pattern: "mallory@example.com",
        effect: "deny",
        priority: 1,
      });
      const probe = async (email: string): Promise<string> =>
        String(bodyOf(await evaluate(evaluator, "md-demo", email).expect(200)).decision);
      const emails = ["ana@example.com", "mallory@example.com", "x@other.org"];
      const before = await Promise.all(emails.map(probe));
      expect(before).toEqual(["allow", "deny", "deny"]);
      const res = bodyOf(
        await w.admin.patch(rs("md-demo"), { mode: "denylist", invertEffects: true }).expect(200),
      );
      expect(res.mode).toBe("denylist");
      expect(res.ruleCount).toBe(3); // las 2 reglas + catch-all
      expect(await Promise.all(emails.map(probe))).toEqual(before);
      await w.admin.patch(rs("md-demo"), { mode: "allowlist", invertEffects: true }).expect(409); // ya hay catch-all
      await w.admin.patch(rs("md-demo"), { invertEffects: true }).expect(422);
    });

    it("cambio de modo sin invertir solo cambia el default", async () => {
      await create("md2-demo", { mode: "denylist" });
      await addRule("md2-demo", {
        target: "domain",
        operator: "equals",
        pattern: "spam.example",
        effect: "deny",
      });
      await w.admin.patch(rs("md2-demo"), { mode: "allowlist" }).expect(200);
      expect(
        bodyOf(await evaluate(evaluator, "md2-demo", "a@ok.example").expect(200)).decision,
      ).toBe("deny");
    });

    it("copiar un ruleset con sus reglas vivas", async () => {
      await create("cp-src");
      await addRule("cp-src", { target: "domain", operator: "equals", pattern: "example.com" });
      const gone = await addRule("cp-src", {
        target: "domain",
        operator: "equals",
        pattern: "example.org",
      });
      await w.admin.delete(rules("cp-src", `/${String(gone.id)}`)).expect(204);
      const copy = bodyOf(
        await w.admin
          .post(`${rs("cp-src")}/copy`, { code: "cp-dst", name: "Copia", mode: "denylist" })
          .expect(201),
      );
      expect(copy).toMatchObject({ code: "cp-dst", mode: "denylist", ruleCount: 1, version: 1 });
      await w.admin.post(`${rs("cp-src")}/copy`, { code: "cp-dst", name: "Copia" }).expect(409);
    });
  });

  describe("probar y validar", () => {
    it("decisión, motivo, regla y traza; regla borrador sin guardar", async () => {
      await create("pr-demo");
      const r = await addRule("pr-demo", {
        target: "domain",
        operator: "equals",
        pattern: "example.com",
        priority: 10,
      });
      const hit = bodyOf(
        await w.admin.post(rs("pr-demo") + "/test", { email: " Ana@EXAMPLE.com " }).expect(200),
      );
      expect(hit).toMatchObject({
        decision: "allow",
        reason: "rule",
        ruleId: r.id,
        normalizedEmail: "Ana@example.com",
        draft: false,
        suspended: false,
      });
      expect(list(hit.trace)).toEqual([
        { ruleId: r.id, priority: 10, effect: "allow", status: "matched" },
      ]);
      const draft = bodyOf(
        await w.admin
          .post(rs("pr-demo") + "/test", {
            email: "x@example.com",
            draftRule: {
              target: "email",
              operator: "glob",
              pattern: "x@*",
              effect: "deny",
              priority: 1,
            },
          })
          .expect(200),
      );
      expect(draft).toMatchObject({ decision: "deny", ruleId: "draft", draft: true });
      expect(list(bodyOf(await w.admin.get(rules("pr-demo")).expect(200)).items)).toHaveLength(1);
      const bad = await w.admin
        .post(rs("pr-demo") + "/test", {
          email: "x@example.com",
          draftRule: { target: "domain", operator: "regex", pattern: "(", effect: "allow" },
        })
        .expect(422);
      expect(bodyOf(bad).code).toBe("EMAIL_RULE_INVALID");
      const mal = bodyOf(
        await w.admin.post(rs("pr-demo") + "/test", { email: "no-valido" }).expect(200),
      );
      expect(mal).toMatchObject({ decision: "deny", reason: "malformed", normalizedEmail: null });
    });

    it("validate-pattern normaliza o explica", async () => {
      const ok = bodyOf(
        await w.admin
          .post(`${rs()}/validate-pattern`, {
            target: "domain",
            operator: "equals",
            pattern: "Bücher.example",
            effect: "allow",
          })
          .expect(200),
      );
      expect(ok).toMatchObject({ valid: true, normalized: { pattern: "xn--bcher-kva.example" } });
      const bad = bodyOf(
        await w.admin
          .post(`${rs()}/validate-pattern`, {
            target: "domain",
            operator: "regex",
            pattern: "(?=x)",
            effect: "allow",
          })
          .expect(200),
      );
      expect(bad).toEqual({ valid: false, problems: ["pattern"] });
    });
  });

  describe("importar y exportar", () => {
    const HEAD = "target,operator,pattern,effect,priority,description\n";

    it("dry run: a crear, duplicados y errores por línea; no escribe nada", async () => {
      await create("im-demo");
      await addRule("im-demo", { target: "domain", operator: "equals", pattern: "example.com" });
      const csv =
        HEAD +
        "domain,equals,example.com,allow,,ya existe\n" +
        "domain,equals,example.org,allow,5,nueva\n" +
        "domain,equals,EXAMPLE.ORG,deny,,duplicada en el archivo\n" +
        "domain,regex,(,allow,,mala\n" +
        "domain,equals,x.net,allow,abc,prioridad\n";
      const res = bodyOf(
        await w.admin.post(rules("im-demo", "/import"), { csv, dryRun: true }).expect(200),
      );
      expect(res).toMatchObject({
        dryRun: true,
        applied: false,
        total: 5,
        toCreate: 1,
        duplicates: 2,
        errorCount: 2,
      });
      const preview = list(res.preview);
      expect(preview.map((p) => [p.line, p.status])).toEqual([
        [2, "duplicate"],
        [3, "create"],
        [4, "duplicate"],
        [5, "error"],
        [6, "error"],
      ]);
      expect(preview[4]?.problems).toEqual(["priority"]);
      expect(bodyOf(await w.admin.get(rules("im-demo")).expect(200)).total).toBe(1);
    });

    it("aplicar es todo-o-nada: con errores 422 y nada cambia; sin errores crea y sube la versión", async () => {
      await create("ap-demo");
      const bad = await w.admin
        .post(rules("ap-demo", "/import"), {
          csv: `${HEAD}domain,equals,example.com,allow,,\ndomain,nope,x,allow,,\n`,
        })
        .expect(422);
      expect(bodyOf(bad).code).toBe("EMAIL_RULE_INVALID");
      expect(bodyOf(await w.admin.get(rules("ap-demo")).expect(200)).total).toBe(0);
      const ok = bodyOf(
        await w.admin
          .post(rules("ap-demo", "/import"), {
            csv: `${HEAD}domain,equals,example.com,allow,,a\nemail,glob,*@example.org,deny,1,b\n`,
          })
          .expect(200),
      );
      expect(ok).toMatchObject({ applied: true, toCreate: 2 });
      expect(bodyOf(await w.admin.get(rs("ap-demo")).expect(200)).version).toBe(2);
      const ev = t.prisma.auditEvent.rows.find((r) => r.action === "admin.email-rules.import");
      expect(ev).toBeDefined();
    });

    it("importar desde otro ruleset; CSV con encabezado inválido o fuente ambigua", async () => {
      await create("fr-src");
      await addRule("fr-src", { target: "domain", operator: "equals", pattern: "example.com" });
      await create("fr-dst");
      const res = bodyOf(
        await w.admin.post(rules("fr-dst", "/import"), { fromRuleset: "fr-src" }).expect(200),
      );
      expect(res).toMatchObject({ applied: true, toCreate: 1 });
      await w.admin.post(rules("fr-dst", "/import"), { fromRuleset: "no-existe" }).expect(404);
      await w.admin.post(rules("fr-dst", "/import"), { csv: "a,b\n1,2" }).expect(422);
      await w.admin
        .post(rules("fr-dst", "/import"), { csv: HEAD, fromRuleset: "fr-src" })
        .expect(422);
      await w.admin.post(rules("fr-dst", "/import"), {}).expect(422);
    });

    it("exporta CSV con protección contra inyección de fórmulas y se reimporta igual", async () => {
      await create("ex-demo");
      await addRule("ex-demo", {
        target: "email",
        operator: "glob",
        pattern: "=cmd|'/c calc'!A1@*",
        description: "@evil",
      });
      await addRule("ex-demo", {
        target: "email",
        operator: "glob",
        pattern: "+tag@*",
        effect: "deny",
        priority: 1,
      });
      const res = await w.admin.get(rules("ex-demo", "/export")).expect(200);
      expect(res.headers["content-type"]).toContain("text/csv");
      expect(res.headers["content-disposition"]).toContain("email-rules-ex-demo.csv");
      const text = res.text;
      expect(text).toContain("'+tag@*");
      expect(text).toContain("'=cmd|'/c calc'!A1@*");
      expect(text).toContain("'@evil");
      expect(text.split("\r\n")[0]).toBe(
        "target,operator,pattern,effect,priority,caseSensitive,matchSubdomains,validFrom,validUntil,active,description,reason",
      );
      await create("ex-back");
      const back = bodyOf(
        await w.admin.post(rules("ex-back", "/import"), { csv: text }).expect(200),
      );
      expect(back).toMatchObject({ applied: true, toCreate: 2 });
      const items = list(bodyOf(await w.admin.get(rules("ex-back")).expect(200)).items);
      expect(items.map((r) => r.pattern)).toEqual(["+tag@*", "=cmd|'/c calc'!A1@*"]);
    });
  });

  describe("POST /v1/email-rules/evaluate", () => {
    it("decide por regla y por default, con version y cacheTtl", async () => {
      await create("ev-demo");
      await addRule("ev-demo", { target: "domain", operator: "equals", pattern: "example.com" });
      const allow = bodyOf(await evaluate(evaluator, "ev-demo", "ana@example.com").expect(200));
      expect(allow).toMatchObject({ decision: "allow", reason: "rule", version: 2, cacheTtl: 300 });
      expect(typeof allow.ruleId).toBe("string");
      const d = bodyOf(await evaluate(evaluator, "ev-demo", "ana@other.org").expect(200));
      expect(d).toMatchObject({ decision: "deny", reason: "default", cacheTtl: 60 });
      expect(d.ruleId).toBeUndefined();
      const m = bodyOf(await evaluate(evaluator, "ev-demo", "sin-arroba").expect(200));
      expect(m).toMatchObject({ decision: "deny", reason: "malformed" });
    });

    it("ruleset suspendido: allow ruleset-suspended; al reactivar vuelve a aplicar", async () => {
      await create("su-demo");
      await w.admin.patch(rs("su-demo"), { status: "suspended" }).expect(200);
      expect(
        bodyOf(await evaluate(evaluator, "su-demo", "a@example.com").expect(200)),
      ).toMatchObject({
        decision: "allow",
        reason: "ruleset-suspended",
      });
      await w.admin.patch(rs("su-demo"), { status: "active" }).expect(200);
      expect(
        bodyOf(await evaluate(evaluator, "su-demo", "a@example.com").expect(200)).decision,
      ).toBe("deny");
    });

    it("aislamiento por tenant: el ruleset de otro tenant es 404 (igual que uno inexistente)", async () => {
      await create("iso-demo");
      await evaluate(evaluatorB, "iso-demo", "a@example.com").expect(404);
      await evaluate(evaluator, "no-existe", "a@example.com").expect(404);
      await evaluate(evaluator, "iso-demo", "a@example.com").expect(200);
    });

    it("exige el scope email-rules:evaluate y una credencial válida; valida el cuerpo", async () => {
      await create("sc-demo");
      await evaluate(noScope, "sc-demo", "a@example.com").expect(403);
      await call(
        t,
        "post",
        "/v1/email-rules/evaluate",
        {},
        JSON.stringify({ ruleset: "sc-demo", email: "a@example.com" }),
      ).expect(401);
      await evaluate(evaluator, "Mal_Code", "a@example.com").expect(400);
      await call(
        t,
        "post",
        "/v1/email-rules/evaluate",
        { headers: { Authorization: basicAuth(evaluator.clientId, String(evaluator.secret)) } },
        JSON.stringify({ ruleset: "sc-demo", email: "a@example.com", extra: 1 }),
      ).expect(400);
    });

    it("los cambios del admin se ven en la versión (clave de caché del consumidor)", async () => {
      await create("vc-demo");
      const v1 = Number(
        bodyOf(await evaluate(evaluator, "vc-demo", "a@example.com").expect(200)).version,
      );
      await addRule("vc-demo", { target: "domain", operator: "equals", pattern: "example.com" });
      const after = bodyOf(await evaluate(evaluator, "vc-demo", "a@example.com").expect(200));
      expect(Number(after.version)).toBe(v1 + 1);
      expect(after.decision).toBe("allow");
    });
  });
  describe("alias, motivo por regla y dueños del ruleset (oleada 16a)", () => {
    it("aliasPolicy: default allow; con deny rechaza el +etiqueta con alias-not-allowed y matchedBy", async () => {
      const created = await create("al-demo");
      expect(created).toMatchObject({ aliasPolicy: "allow", ownerClients: [] });
      await addRule("al-demo", { target: "domain", operator: "equals", pattern: "example.com" });
      const allow = bodyOf(await evaluate(evaluator, "al-demo", "ana+x@example.com").expect(200));
      expect(allow).toMatchObject({
        decision: "allow",
        reason: "rule",
        matchedBy: "rule",
        normalizedEmail: "ana+x@example.com",
        canonicalEmail: "ana@example.com",
      });
      await w.admin.patch(rs("al-demo"), { aliasPolicy: "deny" }).expect(200);
      const deny = bodyOf(await evaluate(evaluator, "al-demo", "ana+x@example.com").expect(200));
      expect(deny).toMatchObject({
        decision: "deny",
        reason: "alias-not-allowed",
        matchedBy: "alias-policy",
        canonicalEmail: "ana@example.com",
      });
      expect(deny.ruleId).toBeUndefined();
      expect(
        bodyOf(await evaluate(evaluator, "al-demo", "ana@example.com").expect(200)),
      ).toMatchObject({ decision: "allow", matchedBy: "rule" });
      const m = bodyOf(await evaluate(evaluator, "al-demo", "sin-arroba").expect(200));
      expect(m).toMatchObject({ matchedBy: "malformed", normalizedEmail: null });
      await w.admin.patch(rs("al-demo"), { aliasPolicy: "otra" }).expect(400);
      const ev = t.prisma.auditEvent.rows.find(
        (r) => r.action === "admin.email-rulesets.update-alias-policy",
      );
      expect(ev).toBeDefined();
    });

    it("el canónico cuenta en las reglas de email: equals y not_equals", async () => {
      await create("ca-demo");
      await addRule("ca-demo", {
        target: "email",
        operator: "equals",
        pattern: "vip@example.com",
        priority: 1,
      });
      expect(
        bodyOf(await evaluate(evaluator, "ca-demo", "vip+promo@example.com").expect(200)),
      ).toMatchObject({ decision: "allow", matchedBy: "rule" });
      await create("ca-neg", { mode: "denylist" });
      await addRule("ca-neg", {
        target: "email",
        operator: "not_equals",
        pattern: "vip@example.com",
        effect: "deny",
      });
      // vip+x: el canónico coincide con el patrón, así que not_equals NO aplica (queda el default allow)
      expect(
        bodyOf(await evaluate(evaluator, "ca-neg", "vip+x@example.com").expect(200)),
      ).toMatchObject({ decision: "allow", reason: "default" });
      expect(
        bodyOf(await evaluate(evaluator, "ca-neg", "otro@example.com").expect(200)),
      ).toMatchObject({ decision: "deny", reason: "rule" });
    });

    it("reason por regla: alta, edición, validación, traza de probar y CSV ida y vuelta", async () => {
      await create("rs-demo");
      const r = await addRule("rs-demo", {
        target: "domain",
        operator: "equals",
        pattern: "example.com",
        reason: "Convenio con el cliente",
      });
      expect(r.reason).toBe("Convenio con el cliente");
      await w.admin
        .post(rules("rs-demo"), {
          effect: "allow",
          target: "domain",
          operator: "equals",
          pattern: "example.org",
          reason: "x".repeat(256),
        })
        .expect(400);
      const upd = bodyOf(
        await w.admin
          .patch(rules("rs-demo", `/${String(r.id)}`), { reason: "Convenio 2026" })
          .expect(200),
      );
      expect(upd.reason).toBe("Convenio 2026");
      const test = bodyOf(
        await w.admin.post(`${rs("rs-demo")}/test`, { email: "a@example.com" }).expect(200),
      );
      const trace = list(test.trace);
      expect(trace[0]).toMatchObject({ status: "matched", reason: "Convenio 2026" });
      expect(test).toMatchObject({ matchedBy: "rule", canonicalEmail: "a@example.com" });
      const csv = (await w.admin.get(rules("rs-demo", "/export")).expect(200)).text;
      expect(csv.split("\r\n")[1]).toContain("Convenio 2026");
      await create("rs-back");
      await w.admin.post(rules("rs-back", "/import"), { csv }).expect(200);
      expect(list(bodyOf(await w.admin.get(rules("rs-back")).expect(200)).items)[0]?.reason).toBe(
        "Convenio 2026",
      );
      // un CSV anterior, sin la columna reason, sigue importando
      await create("rs-old");
      const old = await w.admin
        .post(rules("rs-old", "/import"), {
          csv: "target,operator,pattern,effect\ndomain,equals,example.com,allow\n",
        })
        .expect(200);
      expect(bodyOf(old)).toMatchObject({ applied: true, toCreate: 1 });
    });

    it("ownerClients: valida existencia en el tenant, y solo los dueños evalúan (404 genérico al resto)", async () => {
      await create("ow-demo");
      await w.admin.patch(rs("ow-demo"), { ownerClients: ["no-existe"] }).expect(422);
      // un cliente de OTRO tenant tampoco vale
      await w.admin.patch(rs("ow-demo"), { ownerClients: [evaluatorB.clientId] }).expect(422);
      await w.admin
        .patch(rs("ow-demo"), {
          ownerClients: Array.from({ length: 21 }, (_, i) => `c${String(i)}`),
        })
        .expect(400);
      const set = bodyOf(
        await w.admin.patch(rs("ow-demo"), { ownerClients: [evaluator.clientId] }).expect(200),
      );
      expect(set.ownerClients).toEqual([evaluator.clientId]);
      await evaluate(evaluator, "ow-demo", "a@example.com").expect(200);
      const foreign = await evaluate(noScopeWithEvaluate, "ow-demo", "a@example.com").expect(404);
      const missing = await evaluate(noScopeWithEvaluate, "no-existe", "a@example.com").expect(404);
      expect({ ...foreign.body, traceId: "" }).toEqual({ ...missing.body, traceId: "" });
      // vacío = como hoy: cualquier cliente del tenant con el scope
      await w.admin.patch(rs("ow-demo"), { ownerClients: [] }).expect(200);
      await evaluate(noScopeWithEvaluate, "ow-demo", "a@example.com").expect(200);
      expect(
        t.prisma.auditEvent.rows.some((r) => r.action === "admin.email-rulesets.update-owners"),
      ).toBe(true);
    });

    it("copiar un ruleset conserva aliasPolicy, dueños y motivos", async () => {
      await create("cq-src", { aliasPolicy: "deny", ownerClients: [evaluator.clientId] });
      await addRule("cq-src", {
        target: "domain",
        operator: "equals",
        pattern: "example.com",
        reason: "motivo",
      });
      const copy = bodyOf(
        await w.admin.post(`${rs("cq-src")}/copy`, { code: "cq-dst", name: "Copia" }).expect(201),
      );
      expect(copy).toMatchObject({ aliasPolicy: "deny", ownerClients: [evaluator.clientId] });
      expect(list(bodyOf(await w.admin.get(rules("cq-dst")).expect(200)).items)[0]?.reason).toBe(
        "motivo",
      );
    });
  });
});
