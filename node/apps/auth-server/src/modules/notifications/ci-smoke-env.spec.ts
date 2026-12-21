// El humo de CI de la imagen standalone arranca con NODE_ENV=production y un juego fijo de variables
// (`-e` del `docker run` + el `ENV` del Dockerfile). Este test valida ESE juego contra el esquema para
// no descubrir en CI que falta una variable obligatoria de producción.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { NotificationConfigError, buildProviderChains } from "./provider-registry";
import { ConsoleNotificationAdapter } from "./console-notification.adapter";
import { ConfigError, parseEnv } from "../../core/config";

const ROOT = join(__dirname, "../../../../../..");
const workflow = readFileSync(join(ROOT, ".github/workflows/ci-deploy.yml"), "utf8");
const dockerfile = readFileSync(join(ROOT, "deploy/docker/standalone.Dockerfile"), "utf8");

/** Variables `-e NOMBRE=valor` del primer `docker run` del job `standalone`. */
function smokeEnv(): Record<string, string> {
  const job = workflow.slice(workflow.indexOf("\n  standalone:"));
  const run = job.slice(job.indexOf("docker run -d"), job.indexOf('"$IMAGE"'));
  const env: Record<string, string> = {};
  for (const m of run.matchAll(/-e\s+([A-Z][A-Z0-9_]*)=("[^"]*"|'[^']*'|\S+)/g)) {
    const raw = m[2] ?? "";
    // Valores dinámicos del workflow: la master key efímera y el puerto del bucle ("$2").
    const value = raw.replace(/^["']|["']$/g, "");
    env[m[1] ?? ""] = value.includes("$ROOT_KEY")
      ? "ab".repeat(32)
      : value === "$2"
        ? "3000"
        : value;
  }
  return env;
}

/** `ENV` de la etapa runtime del Dockerfile. */
function imageEnv(): Record<string, string> {
  const block =
    /^ENV ((?:.*\\\r?\n)*.*)$/m.exec(
      dockerfile.slice(dockerfile.lastIndexOf("\nENV NODE_ENV")),
    )?.[1] ?? "";
  const env: Record<string, string> = {};
  for (const m of block.matchAll(/([A-Z][A-Z0-9_]*)=(\S+)/g)) env[m[1] ?? ""] = m[2] ?? "";
  return env;
}

describe("humo de CI de la imagen standalone: entorno de producción", () => {
  const env = { ...imageEnv(), ...smokeEnv() };

  it("el juego de variables se extrae completo del workflow y del Dockerfile", () => {
    expect(env.NODE_ENV).toBe("production");
    expect(env.NOTIFY_SMS_PROVIDERS).toBe("none");
    expect(env.NOTIFY_EMAIL_PROVIDERS).toBe("smtp");
    expect(env.GUARDIAN_DATABASE_URL).toContain("postgresql://");
  });

  it("valida contra el esquema en NODE_ENV=production", () => {
    const config = parseEnv(env);
    expect(config.isProduction).toBe(true);
    expect(config.notifications.smsDisabled).toBe(true);
    expect(config.notifications.emailChain).toEqual(["smtp"]);
  });

  it("el arranque de notificaciones no falla: sms apagado y email por SMTP", () => {
    const config = parseEnv(env);
    const chains = buildProviderChains(config, new ConsoleNotificationAdapter());
    expect(chains.sms).toEqual([]);
    expect(chains.email.map((p) => p.name)).toEqual(["smtp"]);
  });

  it("sin NOTIFY_SMS_PROVIDERS=none el humo fallaría al arrancar (la regresión que este test evita)", () => {
    const without = { ...env };
    delete without.NOTIFY_SMS_PROVIDERS;
    expect(() => buildProviderChains(parseEnv(without), new ConsoleNotificationAdapter())).toThrow(
      NotificationConfigError,
    );
  });

  it("cada variable obligatoria que falte se informa por nombre", () => {
    const noIssuer = { ...env };
    delete noIssuer.ISSUER_URL;
    expect(() => parseEnv(noIssuer)).toThrow(ConfigError);
  });
});
