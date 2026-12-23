// Detalle de un recurso (API): su catálogo de permisos y la asignación a roles. Los permisos tienen
// la forma `recurso:acción` (hasta 4 segmentos; `*` solo al final) y se asignan a ROLES del tenant:
// el token que se pide con `resource=<identificador>` lleva solo los permisos de ESE recurso. Quitar
// un permiso del catálogo o cambiar una asignación exige step-up (lo atiende la sesión).
import { useEffect, useState, type SyntheticEvent } from "react";
import { AttributesEditor } from "../components/AttributeFields";
import { text } from "../api/forms";
import { query, tenantPath } from "../api/http";
import { arrayOf, page } from "../api/parse";
import { resource, role, roleGrant, type Resource, type Role, type RoleGrant } from "../api/models";
import {
  ActionStatus,
  Area,
  Check,
  ConfirmButton,
  Select,
  Section,
  TableScroll,
} from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";
import { Tour } from "../tour/Tour";
import { parsePermissionLines } from "./resource-draft";
import { ResourceClientGrants } from "./ResourceClientGrants";

export function ResourceDetail(props: {
  readonly resourceId: string;
  readonly onChanged: () => void;
}) {
  const { api, can, tenantId } = useSession();
  const { t, lang } = useI18n();
  const action = useAction();
  const [detail, setDetail] = useState<Resource | undefined>(undefined);
  const [grants, setGrants] = useState<readonly RoleGrant[]>([]);
  const [roles, setRoles] = useState<readonly Role[]>([]);
  const [roleId, setRoleId] = useState("");
  const [tick, setTick] = useState(0);
  const base = tenantPath(tenantId, `/resources/${encodeURIComponent(props.resourceId)}`);
  const reload = (): void => {
    setTick((n) => n + 1);
    props.onChanged();
  };

  useEffect(() => {
    let cancelled = false;
    void Promise.all([
      api.get(base, resource),
      api.get(`${base}/grants`, arrayOf(roleGrant)),
      can("roles:read")
        ? api.get(tenantPath(tenantId, `/roles${query({})}`), page(role))
        : Promise.resolve({ items: [] as readonly Role[], nextCursor: null }),
    ])
      .then(([d, g, r]) => {
        if (cancelled) return;
        setDetail(d);
        setGrants(g);
        setRoles(r.items.filter((x) => x.deletedAt === null));
      })
      .catch(() => {
        if (!cancelled) setDetail(undefined);
      });
    return () => {
      cancelled = true;
    };
  }, [api, base, can, tenantId, tick]);

  if (detail === undefined) return null;
  const canUpdate = can("resources:update");
  const current = grants.find((g) => g.roleId === roleId)?.permissions ?? [];

  async function addPermissions(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    const permissions = parsePermissionLines(text(new FormData(form), "permissions"));
    const ok = await action.run(async () => {
      await api.post(`${base}/permissions`, { permissions });
    }, t("resources.permissionsAdded"));
    if (ok) {
      form.reset();
      reload();
    }
  }

  async function saveGrants(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const keys = new FormData(event.currentTarget)
      .getAll("grant")
      .filter((v): v is string => typeof v === "string");
    const ok = await action.run(async () => {
      await api.put(`${base}/roles/${encodeURIComponent(roleId)}/permissions`, {
        permissions: keys,
      });
    }, t("resources.grantsSaved"));
    if (ok) reload();
  }

  return (
    <>
      <ActionStatus action={action} />
      <Section
        title={t("resources.catalogTitle", { identifier: detail.identifier })}
        tour="resources-catalog"
      >
        <Tour id="resources" />
        <p className="gd-hint">{t("resources.audHint")}</p>
        <TableScroll>
          <table className="gd-table">
            <caption>{t("resources.catalogCaption", { identifier: detail.identifier })}</caption>
            <thead>
              <tr>
                <th scope="col">{t("resources.col.key")}</th>
                <th scope="col">{t("resources.col.description")}</th>
                <th scope="col">{t("resources.col.actions")}</th>
              </tr>
            </thead>
            <tbody>
              {detail.permissions.map((p) => (
                <tr key={p.id}>
                  <td>
                    <code>{p.key}</code>
                  </td>
                  <td>{p.description?.[lang] ?? p.description?.es ?? t("common.none")}</td>
                  <td>
                    {canUpdate && (
                      <ConfirmButton
                        label={t("resources.deletePermissionLabel", { key: p.key })}
                        onConfirm={() => {
                          void action
                            .run(async () => {
                              await api.delete(`${base}/permissions/${encodeURIComponent(p.id)}`);
                            }, t("resources.permissionDeleted"))
                            .then(reload);
                        }}
                      />
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableScroll>
        {canUpdate && (
          <form
            onSubmit={(e) => {
              void addPermissions(e);
            }}
            noValidate
          >
            <Area
              label={t("resources.addPermissions")}
              name="permissions"
              rows={4}
              hint={t("resources.addPermissionsHint")}
              help={t("help.resources.keys")}
            />
            <button className="gd-button" type="submit" disabled={action.busy}>
              {t("resources.add")}
            </button>
          </form>
        )}
      </Section>
      <AttributesEditor
        key={`attrs-${detail.id}`}
        entity="resource"
        path={`/resources/${encodeURIComponent(detail.id)}`}
        name={detail.identifier}
        current={detail.attributes}
        canWrite={canUpdate}
        onSaved={props.onChanged}
      />
      <Section title={t("resources.grantsTitle")} tour="resources-grants">
        <p className="gd-hint">{t("resources.grantsHint")}</p>
        <ul>
          {grants.length === 0 && <li>{t("resources.noGrants")}</li>}
          {grants.map((g) => (
            <li key={g.roleId}>
              <strong>{g.roleName}</strong>: <code>{g.permissions.join(" ")}</code>
            </li>
          ))}
        </ul>
        {canUpdate && roles.length > 0 && (
          <form
            key={`${roleId}:${current.join(",")}`}
            onSubmit={(e) => {
              void saveGrants(e);
            }}
            noValidate
          >
            <Select
              label={t("resources.role")}
              name="role"
              value={roleId}
              help={t("help.resources.grants")}
              onChange={(e) => {
                setRoleId(e.target.value);
              }}
              options={[
                { value: "", label: t("resources.chooseRole") },
                ...roles.map((r) => ({ value: r.id, label: r.name })),
              ]}
            />
            {roleId !== "" && (
              <fieldset className="gd-fieldset">
                <legend>{t("resources.rolePermissions")}</legend>
                {detail.permissions.map((p) => (
                  <Check
                    key={p.id}
                    label={p.key}
                    name="grant"
                    value={p.key}
                    defaultChecked={current.includes(p.key)}
                  />
                ))}
              </fieldset>
            )}
            <button className="gd-button" type="submit" disabled={action.busy || roleId === ""}>
              {t("resources.saveGrants")}
            </button>
          </form>
        )}
      </Section>
      <ResourceClientGrants detail={detail} base={base} />
    </>
  );
}
