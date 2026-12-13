// Proveedores de notificación: cadena efectiva por canal (con el estado del circuito, sin
// credenciales), alta y edición de proveedores en base, prueba de envío y ledger del tenant con el
// destinatario enmascarado. Los secretos son de SOLO ESCRITURA: el formulario los pide en campos
// `password`, se limpian al enviar y la API devuelve únicamente `secretConfigured`; dejarlos vacíos
// al editar conserva el actual. Crear o cambiar un secreto puede quedar pendiente de aprobación
// (maker-checker) y exige step-up.
import { useState, type SyntheticEvent } from "react";
import { items, page, record, type Page } from "../api/parse";
import {
  ledgerEntry,
  notificationProvider,
  providerChannel,
  type LedgerEntry,
  type NotificationProvider,
  type ProviderChannel,
} from "../api/models";
import { ApiError, query, tenantPath } from "../api/http";
import {
  ActionStatus,
  Check,
  ConfirmButton,
  DataTable,
  Field,
  IncludeDeletedToggle,
  LifecycleActions,
  Section,
  Select,
  stateLabel,
  when,
} from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useSession } from "../state/session";
import { PENDING } from "./TenantsPage";

type Channel = "sms" | "email";
type Kind = "text" | "number" | "bool";

interface FieldSpec {
  readonly name: string;
  readonly label: string;
  readonly kind: Kind;
  readonly required: boolean;
}

interface TypeSpec {
  readonly channel: Channel;
  readonly settings: readonly FieldSpec[];
  /** Claves del secreto (solo escritura). */
  readonly secret: readonly FieldSpec[];
}

/** Espejo de la tabla cerrada de tipos del servidor (`provider-config.ts`); el servidor valida igual. */
export const PROVIDER_TYPES: Readonly<Record<string, TypeSpec>> = {
  twilio: {
    channel: "sms",
    settings: [
      { name: "accountSid", label: "Account SID", kind: "text", required: true },
      { name: "from", label: "Remitente", kind: "text", required: true },
    ],
    secret: [{ name: "authToken", label: "Auth token", kind: "text", required: true }],
  },
  infobip: {
    channel: "sms",
    settings: [
      { name: "baseUrl", label: "URL base (https)", kind: "text", required: true },
      { name: "from", label: "Remitente", kind: "text", required: false },
    ],
    secret: [{ name: "apiKey", label: "API key", kind: "text", required: true }],
  },
  "aws-sns": {
    channel: "sms",
    settings: [
      { name: "region", label: "Región", kind: "text", required: true },
      { name: "senderId", label: "Sender ID", kind: "text", required: false },
    ],
    secret: [],
  },
  smtp: {
    channel: "email",
    settings: [
      { name: "host", label: "Host SMTP", kind: "text", required: true },
      { name: "port", label: "Puerto", kind: "number", required: false },
      { name: "secure", label: "TLS directo (secure)", kind: "bool", required: false },
      { name: "user", label: "Usuario", kind: "text", required: false },
      { name: "from", label: "Remitente (correo)", kind: "text", required: true },
    ],
    secret: [{ name: "password", label: "Contraseña", kind: "text", required: false }],
  },
  ses: {
    channel: "email",
    settings: [
      { name: "region", label: "Región", kind: "text", required: true },
      { name: "from", label: "Remitente (correo)", kind: "text", required: true },
    ],
    secret: [],
  },
  sendgrid: {
    channel: "email",
    settings: [{ name: "from", label: "Remitente (correo)", kind: "text", required: true }],
    secret: [{ name: "apiKey", label: "API key", kind: "text", required: true }],
  },
};

const typesOf = (channel: Channel): string[] =>
  Object.entries(PROVIDER_TYPES)
    .filter(([, spec]) => spec.channel === channel)
    .map(([type]) => type);

/** Arma `settings` y `secret` desde el formulario; solo lo que se completó. */
function readSpecs(
  data: FormData,
  type: string,
): { settings: Record<string, string | number | boolean>; secret: Record<string, string> } {
  const spec = PROVIDER_TYPES[type];
  const settings: Record<string, string | number | boolean> = {};
  const secret: Record<string, string> = {};
  for (const f of spec?.settings ?? []) {
    const raw = data.get(`s-${f.name}`);
    if (f.kind === "bool") {
      if (raw === "on") settings[f.name] = true;
    } else if (typeof raw === "string" && raw.trim() !== "") {
      settings[f.name] = f.kind === "number" ? Number(raw) : raw.trim();
    }
  }
  for (const f of spec?.secret ?? []) {
    const raw = data.get(`k-${f.name}`);
    if (typeof raw === "string" && raw !== "") secret[f.name] = raw;
  }
  return { settings, secret };
}

function SpecFields(props: {
  readonly type: string;
  readonly current?: NotificationProvider | undefined;
}) {
  const spec = PROVIDER_TYPES[props.type];
  if (spec === undefined) return null;
  return (
    <>
      {spec.settings.map((f) =>
        f.kind === "bool" ? (
          <Check
            key={f.name}
            label={f.label}
            name={`s-${f.name}`}
            defaultChecked={props.current?.settings[f.name] === true}
          />
        ) : (
          <Field
            key={f.name}
            label={f.label}
            name={`s-${f.name}`}
            type={f.kind === "number" ? "number" : "text"}
            required={f.required}
            defaultValue={
              typeof props.current?.settings[f.name] === "string" ||
              typeof props.current?.settings[f.name] === "number"
                ? String(props.current.settings[f.name])
                : ""
            }
          />
        ),
      )}
      {spec.secret.map((f) => (
        <Field
          key={f.name}
          label={`${f.label} (solo escritura)`}
          name={`k-${f.name}`}
          type="password"
          autoComplete="new-password"
          hint={
            props.current?.secretConfigured === true
              ? "Hay un secreto guardado; vacío lo conserva. Nunca se muestra."
              : "Se guarda cifrado y nunca se vuelve a mostrar."
          }
        />
      ))}
    </>
  );
}

export function ProvidersPage() {
  const { api, can, tenantId } = useSession();
  const [channels, setChannels] = useState<readonly ProviderChannel[] | undefined>(undefined);
  const [withDeleted, setWithDeleted] = useState(false);
  const [editing, setEditing] = useState<NotificationProvider | undefined>(undefined);
  const [testing, setTesting] = useState<NotificationProvider | undefined>(undefined);
  const [newChannel, setNewChannel] = useState<Channel>("email");
  const [newType, setNewType] = useState("smtp");
  const create = useAction();
  const edit = useAction();
  const test = useAction();
  const manage = useAction();

  const providers = useList(
    (cursor): Promise<Page<NotificationProvider>> =>
      api.get(
        `/v1/admin/notification-providers${query({ cursor, includeDeleted: withDeleted })}`,
        (v) => {
          const r = record(v);
          // La misma respuesta trae la cadena efectiva por canal: una sola llamada.
          if (cursor === undefined) setChannels(items(providerChannel)({ items: r?.channels }));
          return page(notificationProvider)({
            items: r?.items ?? [],
            nextCursor: r?.nextCursor ?? null,
          });
        },
      ),
    `providers:${String(withDeleted)}`,
  );
  const ledger = useList(
    (): Promise<Page<LedgerEntry>> =>
      api.get(tenantPath(tenantId, "/notifications"), page(ledgerEntry)),
    `ledger:${tenantId}`,
  );

  async function submitCreate(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const name = data.get("name");
    const priority = data.get("priority");
    if (typeof name !== "string") return;
    const { settings, secret } = readSpecs(data, newType);
    const ok = await create.run(async () => {
      const res = await api.post("/v1/admin/notification-providers", {
        channel: newChannel,
        type: newType,
        name: name.trim(),
        ...(typeof priority === "string" && priority !== "" ? { priority: Number(priority) } : {}),
        settings,
        ...(Object.keys(secret).length > 0 ? { secret } : {}),
      });
      return res.status === 202 ? PENDING : undefined;
    }, "Proveedor creado.");
    if (ok) {
      form.reset();
      providers.reload();
    }
  }

  async function submitEdit(
    event: SyntheticEvent<HTMLFormElement>,
    current: NotificationProvider,
  ): Promise<void> {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const name = data.get("name");
    const priority = data.get("priority");
    const { settings, secret } = readSpecs(data, current.type);
    const ok = await edit.run(async () => {
      const res = await api.patch(
        `/v1/admin/notification-providers/${encodeURIComponent(current.id)}`,
        {
          ...(typeof name === "string" && name.trim() !== current.name
            ? { name: name.trim() }
            : {}),
          ...(typeof priority === "string" && priority !== ""
            ? { priority: Number(priority) }
            : {}),
          settings,
          ...(Object.keys(secret).length > 0 ? { secret } : {}),
        },
      );
      return res.status === 202 ? PENDING : undefined;
    }, "Proveedor actualizado.");
    if (ok) {
      setEditing(undefined);
      providers.reload();
    }
  }

  async function submitTest(
    event: SyntheticEvent<HTMLFormElement>,
    current: NotificationProvider,
  ): Promise<void> {
    event.preventDefault();
    const to = new FormData(event.currentTarget).get("to");
    if (typeof to !== "string") return;
    await test.run(async () => {
      const res = await api.post(
        `/v1/admin/notification-providers/${encodeURIComponent(current.id)}/test`,
        { to: to.trim() },
      );
      const r = record(res.body);
      if (typeof r?.delivered !== "boolean") throw new ApiError(502);
      const code = typeof r.errorCode === "string" ? ` (${r.errorCode})` : "";
      return r.delivered ? "Mensaje de prueba entregado." : `No se pudo entregar${code}.`;
    });
  }

  return (
    <>
      <Section title="Proveedores configurados">
        {channels?.map((c) => (
          <div key={c.channel}>
            <h3>Canal {c.channel}</h3>
            {c.providers.length === 0 ? (
              <p className="gd-hint">Sin proveedores configurados.</p>
            ) : (
              <ol aria-label={`Cadena de ${c.channel}`}>
                {c.providers.map((p) => (
                  <li key={p.name}>
                    {p.name} — circuito {p.state}
                  </li>
                ))}
              </ol>
            )}
          </div>
        ))}
      </Section>
      <Section title="Proveedores de notificación">
        <ActionStatus action={manage} />
        <IncludeDeletedToggle checked={withDeleted} onChange={setWithDeleted} />
        <DataTable
          caption="Proveedores en base"
          list={providers}
          rowKey={(p) => p.id}
          empty="No hay proveedores en base: rige la configuración de entorno."
          columns={[
            { header: "Nombre", cell: (p) => p.name },
            { header: "Canal", cell: (p) => p.channel },
            { header: "Tipo", cell: (p) => p.type },
            { header: "Prioridad", cell: (p) => p.priority },
            { header: "Estado", cell: (p) => stateLabel(p.status, p.deletedAt) },
            { header: "Secreto", cell: (p) => (p.secretConfigured ? "configurado" : "no") },
            {
              header: "Acciones",
              cell: (p) => (
                <span className="gd-row-actions">
                  <LifecycleActions
                    name={`proveedor ${p.name}`}
                    status={p.status}
                    deletedAt={p.deletedAt}
                    inactive="disabled"
                    canUpdate={can("notification-providers:update")}
                    busy={manage.busy}
                    onStatus={(status) => {
                      void manage
                        .run(
                          async () => {
                            await api.patch(
                              `/v1/admin/notification-providers/${encodeURIComponent(p.id)}/status`,
                              { status },
                            );
                          },
                          status === "active" ? "Proveedor activado." : "Proveedor inactivado.",
                        )
                        .then(providers.reload);
                    }}
                  />
                  {p.deletedAt === null && can("notification-providers:update") && (
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      onClick={() => {
                        setEditing(p);
                        edit.reset();
                      }}
                    >
                      Editar {p.name}
                    </button>
                  )}
                  {p.deletedAt === null && can("notification-providers:test") && (
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      onClick={() => {
                        setTesting(p);
                        test.reset();
                      }}
                    >
                      Probar {p.name}
                    </button>
                  )}
                  {p.deletedAt === null && can("notification-providers:delete") && (
                    <ConfirmButton
                      label={`Eliminar proveedor ${p.name}`}
                      onConfirm={() => {
                        void manage
                          .run(async () => {
                            await api.delete(
                              `/v1/admin/notification-providers/${encodeURIComponent(p.id)}`,
                            );
                          }, "Proveedor eliminado.")
                          .then(providers.reload);
                      }}
                    />
                  )}
                </span>
              ),
            },
          ]}
        />
      </Section>
      {testing !== undefined && (
        <Section title={`Probar ${testing.name}`}>
          <form
            key={testing.id}
            onSubmit={(e) => {
              void submitTest(e, testing);
            }}
            noValidate
          >
            <Field
              label={testing.channel === "sms" ? "Teléfono de destino" : "Correo de destino"}
              name="to"
              maxLength={254}
              required
              hint="Límite de 3 envíos por minuto y proveedor; queda en el ledger y la auditoría."
            />
            <ActionStatus action={test} />
            <button className="gd-button" type="submit" disabled={test.busy}>
              Enviar prueba
            </button>
          </form>
        </Section>
      )}
      {editing !== undefined && (
        <Section title={`Editar ${editing.name}`}>
          <form
            key={editing.id}
            onSubmit={(e) => {
              void submitEdit(e, editing);
            }}
            noValidate
          >
            <Field
              label="Nombre"
              name="name"
              defaultValue={editing.name}
              maxLength={64}
              pattern="[a-z0-9][a-z0-9._-]*"
            />
            <Field
              label="Prioridad"
              name="priority"
              type="number"
              min={0}
              max={10000}
              defaultValue={String(editing.priority)}
            />
            <SpecFields type={editing.type} current={editing} />
            <ActionStatus action={edit} />
            <button className="gd-button" type="submit" disabled={edit.busy}>
              Guardar proveedor
            </button>
          </form>
        </Section>
      )}
      {can("notification-providers:create") && (
        <Section title="Nuevo proveedor">
          <form
            key={`${newChannel}:${newType}`}
            onSubmit={(e) => {
              void submitCreate(e);
            }}
            noValidate
          >
            <Select
              label="Canal"
              name="channel"
              value={newChannel}
              onChange={(e) => {
                const channel = e.target.value === "sms" ? "sms" : "email";
                setNewChannel(channel);
                setNewType(typesOf(channel)[0] ?? "");
              }}
              options={[
                { value: "email", label: "Email" },
                { value: "sms", label: "SMS" },
              ]}
            />
            <Select
              label="Tipo"
              name="type"
              value={newType}
              onChange={(e) => {
                setNewType(e.target.value);
              }}
              options={typesOf(newChannel).map((t) => ({ value: t, label: t }))}
            />
            <Field
              label="Nombre del proveedor"
              name="name"
              maxLength={64}
              pattern="[a-z0-9][a-z0-9._-]*"
              required
            />
            <Field label="Prioridad" name="priority" type="number" min={0} max={10000} />
            <SpecFields type={newType} />
            <ActionStatus action={create} />
            <button className="gd-button" type="submit" disabled={create.busy}>
              Crear proveedor
            </button>
          </form>
        </Section>
      )}
      {can("notifications:read") && (
        <Section title="Envíos recientes">
          <DataTable
            caption="Ledger de notificaciones"
            list={ledger}
            rowKey={(e) => e.id}
            columns={[
              { header: "Fecha", cell: (e) => when(e.at) },
              { header: "Canal", cell: (e) => e.channel },
              { header: "Proveedor", cell: (e) => e.provider },
              { header: "Destinatario", cell: (e) => e.recipient },
              { header: "Plantilla", cell: (e) => e.template },
              { header: "Estado", cell: (e) => e.status },
            ]}
          />
        </Section>
      )}
    </>
  );
}
