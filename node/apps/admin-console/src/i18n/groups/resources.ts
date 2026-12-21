// Textos de "Recursos (APIs)" (oleada 18b): catálogo de permisos del integrador y su asignación a
// roles, la allowlist de recursos en los clientes OAuth, ayudas (InfoTip) y el tutorial.
import type { Pack } from "./pack";

const es = {
  "route.resources": "Recursos (APIs)",
  "resources.caption": "Recursos (APIs) de {tenant}",
  "resources.col.identifier": "Identificador (aud)",
  "resources.col.name": "Nombre",
  "resources.col.permissions": "Permisos",
  "resources.col.status": "Estado",
  "resources.col.actions": "Acciones",
  "resources.col.key": "Permiso",
  "resources.col.description": "Descripción",
  "resources.new": "Nuevo recurso",
  "resources.create": "Crear recurso",
  "resources.created": "Recurso creado.",
  "resources.field.identifier": "Identificador del recurso",
  "resources.field.identifierHint":
    "URI absoluta o id sin espacios (por ejemplo https://api.example.com). Es el aud del token y no se cambia después.",
  "resources.field.name": "Nombre",
  "resources.field.description": "Descripción",
  "resources.field.permissions": "Permisos del catálogo (uno por línea)",
  "resources.addPermissions": "Agregar permisos (uno por línea)",
  "resources.addPermissionsHint":
    "Forma `clave` o `clave | es | en | pt`. Claves como orders:read u orders:items:*, en minúsculas.",
  "resources.add": "Agregar al catálogo",
  "resources.permissionsAdded": "Permisos agregados al catálogo.",
  "resources.permissionDeleted": "Permiso borrado: ya no sale en los tokens.",
  "resources.deletePermissionLabel": "Borrar el permiso {key}",
  "resources.activated": "Recurso activado.",
  "resources.disabled": "Recurso deshabilitado: los tokens salen sin permisos.",
  "resources.restored": "Recurso restaurado: queda deshabilitado y sin asignaciones.",
  "resources.deleted": "Recurso borrado.",
  "resources.manageLabel": "Administrar {identifier}",
  "resources.deleteLabel": "Borrar el recurso {identifier}",
  "resources.catalogTitle": "Catálogo de {identifier}",
  "resources.catalogCaption": "Permisos del recurso {identifier}",
  "resources.audHint":
    "Un token pedido con resource={identifier} lleva este recurso en aud y, en permissions, solo los permisos de este catálogo que tienen los roles de la persona.",
  "resources.grantsTitle": "Asignación a roles",
  "resources.grantsHint":
    "Los permisos del recurso se asignan a roles del tenant. Cambiar una asignación exige confirmar con MFA.",
  "resources.noGrants": "Ningún rol tiene permisos de este recurso.",
  "resources.role": "Rol",
  "resources.chooseRole": "Elegí un rol",
  "resources.rolePermissions": "Permisos de este recurso para el rol",
  "resources.saveGrants": "Guardar asignación",
  "resources.grantsSaved": "Asignación guardada.",
  "resources.clientGrantsTitle": "Asignación a clientes M2M",
  "resources.clientGrantsHint":
    "Un cliente con client_credentials lleva en permissions solo lo que se le asigna acá, y solo de recursos que están en su allowlist de audiencias. Los usuarios no tienen permisos directos: reciben lo de su rol. Cambiar una asignación exige confirmar con MFA.",
  "resources.noClientGrants": "Ningún cliente M2M tiene permisos de este recurso.",
  "resources.client": "Cliente M2M",
  "resources.chooseClient": "Elegí un cliente",
  "resources.clientPermissions": "Permisos de este recurso para el cliente",
  "resources.saveClientGrants": "Guardar asignación al cliente",
  "resources.clientGrantsSaved": "Asignación al cliente guardada.",
  "resources.noEligibleClients":
    "Ningún cliente con client_credentials tiene este recurso en su allowlist: agregalo desde el acceso del cliente.",
  "oauthClients.resourcesAllow": "Recursos (APIs) a los que puede pedir token",
  "oauthClients.resourcesAllowHint":
    "Se suman a las audiencias de arriba. Un resource fuera de esta lista se rechaza con invalid_target.",
  "help.resources.identifier":
    "Es el valor de aud que verá tu API en el token. Tu API debe validar que aud sea exactamente este identificador.",
  "help.resources.keys":
    "Hasta 4 segmentos separados por dos puntos, en minúsculas; * solo al final (orders:* cubre orders:read). Máximo 200 permisos por recurso.",
  "help.resources.grants":
    "El token lleva la intersección entre los permisos de los roles de la persona y el catálogo de este recurso; nunca permisos de otro recurso.",
  "tour.resources.list.title": "Tus APIs",
  "tour.resources.list.body":
    "Cada recurso es una API tuya con su identificador (aud del token) y su catálogo de permisos.",
  "tour.resources.new.title": "Registrar un recurso",
  "tour.resources.new.body":
    "Definí el identificador y, si querés, los permisos iniciales. El identificador no se cambia después.",
  "tour.resources.catalog.title": "Catálogo de permisos",
  "tour.resources.catalog.body":
    "Acá agregás o quitás los permisos de la API. Quitar uno lo saca también de los roles que lo tenían.",
  "tour.resources.grants.title": "Asignación a roles",
  "tour.resources.grants.body":
    "Elegí un rol y marcá los permisos de este recurso que recibe. Los tokens nuevos ya los llevan.",
} as const;

const en: Pack<typeof es>["en"] = {
  "route.resources": "Resources (APIs)",
  "resources.caption": "Resources (APIs) of {tenant}",
  "resources.col.identifier": "Identifier (aud)",
  "resources.col.name": "Name",
  "resources.col.permissions": "Permissions",
  "resources.col.status": "Status",
  "resources.col.actions": "Actions",
  "resources.col.key": "Permission",
  "resources.col.description": "Description",
  "resources.new": "New resource",
  "resources.create": "Create resource",
  "resources.created": "Resource created.",
  "resources.field.identifier": "Resource identifier",
  "resources.field.identifierHint":
    "Absolute URI or an id without spaces (for example https://api.example.com). It is the token aud and cannot be changed later.",
  "resources.field.name": "Name",
  "resources.field.description": "Description",
  "resources.field.permissions": "Catalog permissions (one per line)",
  "resources.addPermissions": "Add permissions (one per line)",
  "resources.addPermissionsHint":
    "Form `key` or `key | es | en | pt`. Keys such as orders:read or orders:items:*, lowercase.",
  "resources.add": "Add to the catalog",
  "resources.permissionsAdded": "Permissions added to the catalog.",
  "resources.permissionDeleted": "Permission deleted: it no longer appears in tokens.",
  "resources.deletePermissionLabel": "Delete permission {key}",
  "resources.activated": "Resource activated.",
  "resources.disabled": "Resource disabled: tokens are issued without permissions.",
  "resources.restored": "Resource restored: it stays disabled and without assignments.",
  "resources.deleted": "Resource deleted.",
  "resources.manageLabel": "Manage {identifier}",
  "resources.deleteLabel": "Delete resource {identifier}",
  "resources.catalogTitle": "Catalog of {identifier}",
  "resources.catalogCaption": "Permissions of resource {identifier}",
  "resources.audHint":
    "A token requested with resource={identifier} carries this resource in aud and, in permissions, only the permissions of this catalog that the person's roles have.",
  "resources.grantsTitle": "Assignment to roles",
  "resources.grantsHint":
    "Resource permissions are assigned to tenant roles. Changing an assignment requires MFA confirmation.",
  "resources.noGrants": "No role has permissions of this resource.",
  "resources.role": "Role",
  "resources.chooseRole": "Choose a role",
  "resources.rolePermissions": "Permissions of this resource for the role",
  "resources.saveGrants": "Save assignment",
  "resources.grantsSaved": "Assignment saved.",
  "resources.clientGrantsTitle": "Assignment to M2M clients",
  "resources.clientGrantsHint":
    "A client_credentials client carries in permissions only what is assigned to it here, and only for resources in its audience allowlist. Users have no direct permissions: they get their role's. Changing an assignment requires confirming with MFA.",
  "resources.noClientGrants": "No M2M client has permissions of this resource.",
  "resources.client": "M2M client",
  "resources.chooseClient": "Choose a client",
  "resources.clientPermissions": "Permissions of this resource for the client",
  "resources.saveClientGrants": "Save client assignment",
  "resources.clientGrantsSaved": "Client assignment saved.",
  "resources.noEligibleClients":
    "No client_credentials client has this resource in its allowlist: add it from the client's access section.",
  "oauthClients.resourcesAllow": "Resources (APIs) it can request tokens for",
  "oauthClients.resourcesAllowHint":
    "Added to the audiences above. A resource outside this list is rejected with invalid_target.",
  "help.resources.identifier":
    "It is the aud value your API will see in the token. Your API must check that aud is exactly this identifier.",
  "help.resources.keys":
    "Up to 4 colon-separated lowercase segments; * only at the end (orders:* covers orders:read). At most 200 permissions per resource.",
  "help.resources.grants":
    "The token carries the intersection of the person's role permissions and this resource's catalog; never permissions of another resource.",
  "tour.resources.list.title": "Your APIs",
  "tour.resources.list.body":
    "Each resource is an API of yours with its identifier (the token aud) and its permission catalog.",
  "tour.resources.new.title": "Register a resource",
  "tour.resources.new.body":
    "Set the identifier and, if you want, the initial permissions. The identifier cannot be changed later.",
  "tour.resources.catalog.title": "Permission catalog",
  "tour.resources.catalog.body":
    "Add or remove the API's permissions here. Removing one also removes it from the roles that had it.",
  "tour.resources.grants.title": "Assignment to roles",
  "tour.resources.grants.body":
    "Pick a role and tick the permissions of this resource it receives. New tokens already carry them.",
};

const pt: Pack<typeof es>["pt"] = {
  "route.resources": "Recursos (APIs)",
  "resources.caption": "Recursos (APIs) de {tenant}",
  "resources.col.identifier": "Identificador (aud)",
  "resources.col.name": "Nome",
  "resources.col.permissions": "Permissões",
  "resources.col.status": "Estado",
  "resources.col.actions": "Ações",
  "resources.col.key": "Permissão",
  "resources.col.description": "Descrição",
  "resources.new": "Novo recurso",
  "resources.create": "Criar recurso",
  "resources.created": "Recurso criado.",
  "resources.field.identifier": "Identificador do recurso",
  "resources.field.identifierHint":
    "URI absoluta ou id sem espaços (por exemplo https://api.example.com). É o aud do token e não muda depois.",
  "resources.field.name": "Nome",
  "resources.field.description": "Descrição",
  "resources.field.permissions": "Permissões do catálogo (uma por linha)",
  "resources.addPermissions": "Adicionar permissões (uma por linha)",
  "resources.addPermissionsHint":
    "Forma `chave` ou `chave | es | en | pt`. Chaves como orders:read ou orders:items:*, em minúsculas.",
  "resources.add": "Adicionar ao catálogo",
  "resources.permissionsAdded": "Permissões adicionadas ao catálogo.",
  "resources.permissionDeleted": "Permissão apagada: não sai mais nos tokens.",
  "resources.deletePermissionLabel": "Apagar a permissão {key}",
  "resources.activated": "Recurso ativado.",
  "resources.disabled": "Recurso desativado: os tokens saem sem permissões.",
  "resources.restored": "Recurso restaurado: fica desativado e sem atribuições.",
  "resources.deleted": "Recurso apagado.",
  "resources.manageLabel": "Administrar {identifier}",
  "resources.deleteLabel": "Apagar o recurso {identifier}",
  "resources.catalogTitle": "Catálogo de {identifier}",
  "resources.catalogCaption": "Permissões do recurso {identifier}",
  "resources.audHint":
    "Um token pedido com resource={identifier} leva este recurso em aud e, em permissions, só as permissões deste catálogo que os papéis da pessoa têm.",
  "resources.grantsTitle": "Atribuição a papéis",
  "resources.grantsHint":
    "As permissões do recurso são atribuídas a papéis do tenant. Mudar uma atribuição exige confirmar com MFA.",
  "resources.noGrants": "Nenhum papel tem permissões deste recurso.",
  "resources.role": "Papel",
  "resources.chooseRole": "Escolha um papel",
  "resources.rolePermissions": "Permissões deste recurso para o papel",
  "resources.saveGrants": "Salvar atribuição",
  "resources.grantsSaved": "Atribuição salva.",
  "resources.clientGrantsTitle": "Atribuição a clientes M2M",
  "resources.clientGrantsHint":
    "Um cliente client_credentials leva em permissions somente o que lhe é atribuído aqui, e somente de recursos da sua allowlist de audiências. Usuários não têm permissões diretas: recebem as do seu papel. Alterar uma atribuição exige confirmar com MFA.",
  "resources.noClientGrants": "Nenhum cliente M2M tem permissões deste recurso.",
  "resources.client": "Cliente M2M",
  "resources.chooseClient": "Escolha um cliente",
  "resources.clientPermissions": "Permissões deste recurso para o cliente",
  "resources.saveClientGrants": "Salvar atribuição ao cliente",
  "resources.clientGrantsSaved": "Atribuição ao cliente salva.",
  "resources.noEligibleClients":
    "Nenhum cliente client_credentials tem este recurso na sua allowlist: adicione-o na seção de acesso do cliente.",
  "oauthClients.resourcesAllow": "Recursos (APIs) para os quais pode pedir token",
  "oauthClients.resourcesAllowHint":
    "Somam-se às audiências acima. Um resource fora desta lista é rejeitado com invalid_target.",
  "help.resources.identifier":
    "É o valor de aud que sua API verá no token. Sua API deve validar que aud seja exatamente este identificador.",
  "help.resources.keys":
    "Até 4 segmentos em minúsculas separados por dois pontos; * só no final (orders:* cobre orders:read). No máximo 200 permissões por recurso.",
  "help.resources.grants":
    "O token leva a interseção entre as permissões dos papéis da pessoa e o catálogo deste recurso; nunca permissões de outro recurso.",
  "tour.resources.list.title": "Suas APIs",
  "tour.resources.list.body":
    "Cada recurso é uma API sua com seu identificador (o aud do token) e seu catálogo de permissões.",
  "tour.resources.new.title": "Registrar um recurso",
  "tour.resources.new.body":
    "Defina o identificador e, se quiser, as permissões iniciais. O identificador não muda depois.",
  "tour.resources.catalog.title": "Catálogo de permissões",
  "tour.resources.catalog.body":
    "Aqui você adiciona ou remove as permissões da API. Remover uma também a tira dos papéis que a tinham.",
  "tour.resources.grants.title": "Atribuição a papéis",
  "tour.resources.grants.body":
    "Escolha um papel e marque as permissões deste recurso que ele recebe. Os tokens novos já as levam.",
};

export const resources: Pack<typeof es> = { es, en, pt };
