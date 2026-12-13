import { Section } from "../components/ui";
import { useSession } from "../state/session";

export function HomePage() {
  const { me, tenantId } = useSession();
  return (
    <>
      <Section title="Tu sesión">
        <dl className="gd-profile">
          <dt>Cuenta</dt>
          <dd>{me.email}</dd>
          <dt>Tenant de origen</dt>
          <dd>
            {me.tenant.name} ({me.tenant.slug})
          </dd>
          <dt>Operando sobre</dt>
          <dd>{tenantId}</dd>
          <dt>Nivel de autenticación</dt>
          <dd>{me.acr ?? "sin dato"}</dd>
        </dl>
      </Section>
      <Section title="Permisos">
        <p className="gd-hint">
          Los permisos solo guían qué ves: cada operación la autoriza el servidor.
        </p>
        <ul className="gd-chips" aria-label="Permisos concedidos">
          {me.permissions.map((p) => (
            <li key={p}>
              <code>{p}</code>
            </li>
          ))}
        </ul>
      </Section>
    </>
  );
}
