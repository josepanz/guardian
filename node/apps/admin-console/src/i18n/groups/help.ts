// Tutoriales guiados, ayudas contextuales (InfoTip), exportación a CSV y duplicado de roles.
// Cada paso de un tour (`tour/tours.ts`) usa `tour.<clave>.title` y `tour.<clave>.body`.
import type { Pack } from "./pack";

const es = {
  // Tutoriales: marco
  "tour.start": "Ver tutorial",
  "tour.progress": "Paso {n} de {total}",
  "tour.next": "Siguiente",
  "tour.prev": "Anterior",
  "tour.finish": "Finalizar",
  "tour.skip": "Omitir tutorial",
  // Usuarios
  "tour.users.list.title": "Usuarios del tenant",
  "tour.users.list.body":
    "Acá ves a todas las personas del tenant con su estado y último ingreso. Podés activar, inactivar o restaurar desde cada fila.",
  "tour.users.export.title": "Exportar a CSV",
  "tour.users.export.body":
    "Descarga lo que está filtrado en pantalla (hasta 10.000 filas) en un archivo que abre Excel. Nunca incluye contraseñas ni secretos.",
  "tour.users.manage.title": "Administrar un usuario",
  "tour.users.manage.body":
    "Al elegir un usuario podés asignarle o quitarle roles. Asignar un rol privilegiado puede quedar pendiente de aprobación.",
  "tour.users.create.title": "Crear un usuario",
  "tour.users.create.body":
    "Alcanza con el correo. Sin contraseña inicial, la persona define la suya con el enlace de recuperación.",
  // Roles
  "tour.roles.list.title": "Roles del tenant",
  "tour.roles.list.body":
    "Cada rol agrupa permisos. Los roles de sistema vienen con la plataforma y no se pueden borrar ni duplicar.",
  "tour.roles.duplicate.title": "Duplicar un rol",
  "tour.roles.duplicate.body":
    "Precarga el formulario de alta con los permisos del rol original y el nombre “Copia de …”. Revisalo y creá la copia.",
  "tour.roles.export.title": "Exportar a CSV",
  "tour.roles.export.body":
    "Descarga los roles filtrados con sus permisos (separados por espacio) para revisarlos o auditarlos fuera de la consola.",
  "tour.roles.create.title": "Crear un rol",
  "tour.roles.create.body":
    "Los permisos tienen la forma recurso:acción; recurso:* los concede todos. Podés pegarlos uno por línea o separados por coma.",
  "tour.roles.privileged.title": "Roles privilegiados",
  "tour.roles.privileged.body":
    "Si maker-checker está activo, asignar un rol privilegiado necesita la aprobación de un segundo administrador.",
  // API clients
  "tour.clients.list.title": "API clients",
  "tour.clients.list.body":
    "Son las credenciales de las integraciones máquina a máquina. Cada una pertenece a un consumer y tiene sus modos de autenticación y scopes.",
  "tour.clients.export.title": "Exportar a CSV",
  "tour.clients.export.body":
    "Descarga los metadatos de los clients filtrados. Los secretos y las API keys nunca se incluyen: solo se muestran una vez al crearlos.",
  "tour.clients.profiles.title": "Perfiles",
  "tour.clients.profiles.body":
    "Un perfil fija reglas comunes (por ejemplo, vencimiento obligatorio) que se aplican a los clients que lo usan.",
  "tour.clients.create.title": "Crear un client",
  "tour.clients.create.body":
    "Elegí el consumer dueño, un perfil opcional, los modos de autenticación permitidos y los scopes. El secreto se muestra una sola vez.",
  "tour.clients.modes.title": "Modos de autenticación",
  "tour.clients.modes.body":
    "Marcá solo los que la integración necesita: api_key, basic, client_credentials o firmado. Menos modos, menos superficie de ataque.",
  "tour.clients.credentials.title": "Credenciales",
  "tour.clients.credentials.body":
    "Acá regenerás, rotás con gracia o revocás las credenciales del client elegido. Rotar con gracia deja válida la anterior un tiempo.",
  // Consumers y fuentes M2M
  "tour.consumers.list.title": "Consumers",
  "tour.consumers.list.body":
    "Un consumer representa a la aplicación o equipo que consume tus APIs; agrupa a sus API clients.",
  "tour.consumers.sources.title": "Fuentes M2M",
  "tour.consumers.sources.body":
    "Una fuente declara qué audiencia (audience) acepta el tenant para tokens de integraciones máquina a máquina.",
  // Master keys
  "tour.masterKeys.list.title": "Master keys",
  "tour.masterKeys.list.body":
    "Son las versiones de la clave raíz que protege los secretos guardados. Ves su estado y el KCV para verificarlas sin exponer el material.",
  "tour.masterKeys.rotate.title": "Rotar y verificar",
  "tour.masterKeys.rotate.body":
    "Rotar crea una versión pendiente que un segundo administrador aprueba en Aprobaciones, contrastando el KCV. Exige reautenticación.",
  // Captcha: lista
  "tour.captchaList.sites.title": "Sitios de captcha",
  "tour.captchaList.sites.body":
    "Cada sitio tiene su sitekey pública, sus hosts permitidos y su secreta. Desde “Configurar” ajustás los desafíos, eventos y la integración.",
  "tour.captchaList.new.title": "Crear un sitio",
  "tour.captchaList.new.body":
    "Indicá un nombre y los hosts donde se mostrará el widget. La secreta se muestra una sola vez.",
  // Captcha: configuración
  "tour.captchaConfig.ladder.title": "Escalera de desafíos",
  "tour.captchaConfig.ladder.body":
    "Define qué desafío se muestra según el puntaje de riesgo: cuanto más sospechoso, más difícil. El primer escalón empieza en 0.",
  "tour.captchaConfig.pow.title": "Prueba de trabajo",
  "tour.captchaConfig.pow.body":
    "Los bits fijan cuánto trabajo debe hacer el navegador. Más bits frenan más a los bots, pero también demoran a las personas.",
  "tour.captchaConfig.scoring.title": "Puntaje de riesgo",
  "tour.captchaConfig.scoring.body":
    "Cuántos puntos suma cada intento fallido; el puntaje sube y escala al siguiente desafío.",
  "tour.captchaConfig.widget.title": "Widget",
  "tour.captchaConfig.widget.body":
    "Elegí cómo se presenta el captcha a las personas: casilla, invisible o desafío directo.",
  "tour.captchaConfig.gateway.title": "Gateway",
  "tour.captchaConfig.gateway.body":
    "Para delegar en un proveedor externo. Si no lo usás, dejá la sitekey vacía; la secreta del proveedor no se muestra.",
  "tour.captchaConfig.riddles.title": "Banco de adivinanzas",
  "tour.captchaConfig.riddles.body":
    "Preguntas con respuestas de solo escritura: una vez guardadas no se pueden leer, solo reemplazar o quitar.",
  "tour.captchaConfig.save.title": "Revisar y guardar",
  "tour.captchaConfig.save.body":
    "Antes de guardar ves un resumen de cambios y debés indicar el motivo. Si otro administrador cambió algo, la consola te avisa.",
  // Captcha: eventos
  "tour.captchaEvents.list.title": "Eventos del sitio",
  "tour.captchaEvents.list.body":
    "Cada verificación queda registrada con su resultado, host y señales. Sirve para investigar un bloqueo puntual.",
  "tour.captchaEvents.filters.title": "Filtros por resultado",
  "tour.captchaEvents.filters.body":
    "Marcá los resultados que querés ver y acotá por host, rango o IP para encontrar patrones.",
  // Captcha: analytics
  "tour.captchaAnalytics.overview.title": "Analytics",
  "tour.captchaAnalytics.overview.body":
    "Totales y series por período: cuántos desafíos se emitieron, cuántos se resolvieron y cuántos fallaron.",
  "tour.captchaAnalytics.filters.title": "Segmentar",
  "tour.captchaAnalytics.filters.body":
    "Cambiá el rango, la acción, el host o el navegador para comparar. Un pico de fallos en un host suele indicar abuso.",
  // Captcha: integración
  "tour.captchaIntegration.snippets.title": "Integración en tu sitio",
  "tour.captchaIntegration.snippets.body":
    "Fragmentos listos para React, Next.js, NestJS y Java con la sitekey de este sitio. La secreta nunca se muestra: se carga en el backend.",
  "tour.captchaIntegration.baseUrl.title": "URL base",
  "tour.captchaIntegration.baseUrl.body":
    "Es la URL pública de Guardian que usarán los fragmentos. Ajustala si tu sitio accede por otro dominio.",
  // Reglas de email
  "tour.emailRulesList.list.title": "Conjuntos de reglas de email",
  "tour.emailRulesList.list.body":
    "Cada conjunto decide qué correos pueden registrarse. Podés buscar, filtrar por modo o estado y abrir uno para editar sus reglas.",
  "tour.emailRulesList.new.title": "Crear un conjunto",
  "tour.emailRulesList.new.body":
    "El código es único y lo usa la API. El modo define si lo que coincide se permite (allowlist) o se rechaza (denylist).",
  "tour.emailRulesDetail.detail.title": "Detalle del conjunto",
  "tour.emailRulesDetail.detail.body":
    "Resume modo, versión y estado, y ofrece copiar, exportar a CSV o cambiar el modo.",
  "tour.emailRulesDetail.rules.title": "Reglas",
  "tour.emailRulesDetail.rules.body":
    "Se evalúan por prioridad. Una regla marcada “sin efecto” nunca se aplica porque otra anterior ya la cubre.",
  "tour.emailRulesDetail.test.title": "Probar un correo",
  "tour.emailRulesDetail.test.body":
    "Escribí un correo para ver qué regla lo decide, incluso con la regla del formulario como borrador, sin guardar nada.",
  "tour.emailRulesImport.import.title": "Importar reglas",
  "tour.emailRulesImport.import.body":
    "Pegá o subí un CSV, o copiá desde otro conjunto. Primero ves una vista previa; con errores no se aplica nada (todo o nada).",
  "tour.emailRulesImport.export.title": "Exportar reglas",
  "tour.emailRulesImport.export.body":
    "Descarga las reglas en CSV con el mismo formato que acepta la importación; las celdas están protegidas contra fórmulas.",
  // Ayudas contextuales
  "help.mfa.policy":
    "Opcional por defecto; obligatorio solo si lo marcás. Rige el modo más estricto entre tenant, rol y cliente, y los factores permitidos son la intersección de los tres niveles.",
  "help.oauth.appType":
    "Web: sitio, SPA o servidor (redirects https; http solo a localhost fuera de producción). Nativa: app móvil o de escritorio (RFC 8252): siempre cliente público con PKCE, y admite App Links / Universal Links (https), esquema propio o loopback.",
  "help.oauth.nativeRedirects":
    "App Links (Android) y Universal Links (iOS) son redirects https verificados por el sistema operativo: son lo más seguro porque solo tu app puede abrirlos. El esquema propio (com.example.app:/callback, dominio inverso con al menos un punto) lo puede reclamar otra app instalada en el dispositivo: por eso se pide consentimiento. El loopback http://127.0.0.1 o http://[::1] (nunca localhost) sirve para escritorio y CLI; el puerto es libre.",
  "help.oauth.trusted":
    "Solo para apps propias: permite no pedir consentimiento aunque el redirect sea un esquema propio, que otra app podría reclamar. El cambio queda auditado.",
  "help.oauth.attestation":
    "Comprueba que las credenciales llegan de la app oficial y de un dispositivo reconocido (Play Integrity en Android, App Attest en iOS). Sombra verifica y audita sin bloquear: úsala primero. Obligatoria rechaza al que no pruebe. Sube el costo de un cliente falso, pero no lo hace imposible; Play Integrity necesita la cuenta de servicio de Google configurada en el servidor.",
  "help.about": "Ayuda sobre {field}",
  "help.includeDeleted":
    "Muestra también lo eliminado lógicamente, para poder restaurarlo. Requiere el permiso de auditoría.",
  "help.users.password":
    "Opcional. Si la dejás vacía, la persona crea su contraseña desde el enlace de recuperación. Debe cumplir la política de contraseñas.",
  "help.roles.privileged":
    "Un rol privilegiado necesita la aprobación de un segundo administrador al asignarse, si maker-checker está activo.",
  "help.roles.permissions":
    "Formato recurso:acción, por ejemplo users:read. recurso:* concede todas las acciones del recurso. Uno por línea o separados por coma.",
  "help.clients.consumer": "La aplicación o equipo dueño del client.",
  "help.clients.profile":
    "Aplica reglas comunes, como el vencimiento obligatorio o límites de scopes. Es opcional.",
  "help.webhooks.events":
    "Catálogo cerrado: solo estos eventos existen. 'Todos los de usuario' (user.*) cubre también los que se agreguen a la familia. Un webhook pausado no recibe eventos nuevos.",
  "help.webhooks.deliveries":
    "Cada entrega es un intento con reintentos y espera creciente. Si se agotan queda 'fallida' y se puede reentregar. El receptor deduplica por el id del evento.",
  "help.webhooks.redeliver":
    "Crea una entrega nueva del MISMO evento (mismo id): el receptor debe ignorarlo si ya lo procesó.",
  "help.clients.modes":
    "Cómo se autentica el client: api_key (clave estática), basic, client_credentials (OAuth) o signed (firma de la solicitud).",
  "help.clients.scopes":
    "Permisos del client con la forma dominio:acción, separados por coma. Dejalo vacío para usar los del perfil.",
  "help.clients.expiry":
    "Fecha en la que el client deja de ser válido. Conviene fijarla en credenciales temporales; algunos perfiles la exigen.",
  "help.consumers.audience":
    "Identificador de la API destino que aceptan los tokens de esta fuente (claim aud). Debe coincidir exactamente.",
  "help.masterKeys.rotate":
    "Crea una nueva versión de la clave raíz. No se activa sola: otro administrador debe aprobarla en Aprobaciones.",
  "help.captcha.hosts":
    "Dominios donde se muestra el widget, separados por coma. Un host no listado no podrá verificar desafíos.",
  "help.captcha.pow":
    "Dificultad de la prueba de trabajo en bits. Cada bit adicional duplica el trabajo promedio del navegador.",
  "help.captcha.perFailure":
    "Puntos de riesgo que suma cada intento fallido. Con más puntos se llega antes a desafíos más difíciles.",
  "help.captcha.widgetMode":
    "Cómo se presenta el captcha: con casilla, invisible o directo. Afecta la fricción para las personas.",
  "help.captcha.failover":
    "Si el proveedor externo no responde, permite usar el motor local en lugar de bloquear a todos.",
  "help.captcha.gateway":
    "Proveedor externo al que se delega el desafío. Su secreta se carga aparte y no se muestra en la consola.",
  "help.emailRules.code":
    "Identificador único del conjunto: minúsculas, números y guiones. Se usa en la API.",
  "help.emailRules.mode":
    "allowlist: solo se aceptan los correos que coinciden. denylist: se rechazan los que coinciden y el resto pasa.",
  "help.emailRules.pattern":
    "Según el operador: texto exacto, sufijo (por ejemplo un dominio), patrón glob (* y ?) o expresión regular RE2. Se valida antes de guardar.",
  "help.emailRules.alias":
    "deny: rechaza los correos con +etiqueta (usuario+etiqueta@dominio) antes de evaluar las reglas; evita que una misma persona abra varias cuentas. allow: los trata como cualquier otro correo.",
  "help.emailRules.csv":
    "Una regla por línea con los encabezados del archivo exportado. Las celdas que empiezan con ' se leen sin esa comilla.",
  // Exportar a CSV
  "export.button": "Exportar CSV",
  "export.busy": "Exportando…",
  "export.done": "Exportación lista: {count} filas.",
  "export.truncated":
    "Se exportaron solo las primeras {count} filas (tope de {max}). Acotá los filtros para exportar el resto.",
  "export.col.emailVerified": "Correo verificado",
  "export.col.scopes": "Scopes",
  "export.col.changedColumns": "Columnas cambiadas",
  // Duplicar rol
  "roles.duplicateRow": "Duplicar {name}",
  "roles.duplicating":
    "Duplicando el rol {name}: revisá el nombre y los permisos y creá la copia. El original no cambia.",
  "roles.copyName": "Copia de {name}",
} as const;

const en = {
  "tour.start": "View tutorial",
  "tour.progress": "Step {n} of {total}",
  "tour.next": "Next",
  "tour.prev": "Previous",
  "tour.finish": "Finish",
  "tour.skip": "Skip tutorial",
  "tour.users.list.title": "Tenant users",
  "tour.users.list.body":
    "Everyone in the tenant, with their status and last sign-in. You can activate, deactivate or restore from each row.",
  "tour.users.export.title": "Export to CSV",
  "tour.users.export.body":
    "Downloads what is filtered on screen (up to 10,000 rows) as a file Excel opens. It never includes passwords or secrets.",
  "tour.users.manage.title": "Manage a user",
  "tour.users.manage.body":
    "Pick a user to assign or remove roles. Assigning a privileged role may be left pending approval.",
  "tour.users.create.title": "Create a user",
  "tour.users.create.body":
    "An email is enough. Without an initial password, the person sets one through the recovery link.",
  "tour.roles.list.title": "Tenant roles",
  "tour.roles.list.body":
    "Each role groups permissions. System roles ship with the platform and cannot be deleted or duplicated.",
  "tour.roles.duplicate.title": "Duplicate a role",
  "tour.roles.duplicate.body":
    "Pre-fills the create form with the original role's permissions and the name “Copy of …”. Review it and create the copy.",
  "tour.roles.export.title": "Export to CSV",
  "tour.roles.export.body":
    "Downloads the filtered roles with their permissions (space-separated) for review or auditing elsewhere.",
  "tour.roles.create.title": "Create a role",
  "tour.roles.create.body":
    "Permissions look like resource:action; resource:* grants them all. Paste them one per line or comma-separated.",
  "tour.roles.privileged.title": "Privileged roles",
  "tour.roles.privileged.body":
    "If maker-checker is on, assigning a privileged role needs approval from a second administrator.",
  "tour.clients.list.title": "API clients",
  "tour.clients.list.body":
    "These are the credentials of machine-to-machine integrations. Each belongs to a consumer and has its own authentication modes and scopes.",
  "tour.clients.export.title": "Export to CSV",
  "tour.clients.export.body":
    "Downloads the metadata of the filtered clients. Secrets and API keys are never included: they are shown once, when created.",
  "tour.clients.profiles.title": "Profiles",
  "tour.clients.profiles.body":
    "A profile sets shared rules (for example, mandatory expiry) that apply to the clients using it.",
  "tour.clients.create.title": "Create a client",
  "tour.clients.create.body":
    "Choose the owning consumer, an optional profile, the allowed authentication modes and the scopes. The secret is shown only once.",
  "tour.clients.modes.title": "Authentication modes",
  "tour.clients.modes.body":
    "Tick only what the integration needs: api_key, basic, client_credentials or signed. Fewer modes, less attack surface.",
  "tour.clients.credentials.title": "Credentials",
  "tour.clients.credentials.body":
    "Regenerate, rotate with a grace period or revoke the selected client's credentials. A graceful rotation keeps the old one valid for a while.",
  "tour.consumers.list.title": "Consumers",
  "tour.consumers.list.body":
    "A consumer is the application or team that uses your APIs; it groups its API clients.",
  "tour.consumers.sources.title": "M2M sources",
  "tour.consumers.sources.body":
    "A source declares which audience the tenant accepts for machine-to-machine tokens.",
  "tour.masterKeys.list.title": "Master keys",
  "tour.masterKeys.list.body":
    "The versions of the root key that protects stored secrets. You see their state and the KCV to verify them without exposing key material.",
  "tour.masterKeys.rotate.title": "Rotate and verify",
  "tour.masterKeys.rotate.body":
    "Rotating creates a pending version that a second administrator approves in Approvals, checking the KCV. It requires re-authentication.",
  "tour.captchaList.sites.title": "Captcha sites",
  "tour.captchaList.sites.body":
    "Each site has its public sitekey, allowed hosts and secret. Use “Configure” to tune challenges, events and the integration.",
  "tour.captchaList.new.title": "Create a site",
  "tour.captchaList.new.body":
    "Give it a name and the hosts where the widget will be shown. The secret is shown only once.",
  "tour.captchaConfig.ladder.title": "Challenge ladder",
  "tour.captchaConfig.ladder.body":
    "Defines which challenge is shown for each risk score: the more suspicious, the harder. The first step starts at 0.",
  "tour.captchaConfig.pow.title": "Proof of work",
  "tour.captchaConfig.pow.body":
    "The bits set how much work the browser must do. More bits slow bots down more, but also delay people.",
  "tour.captchaConfig.scoring.title": "Risk score",
  "tour.captchaConfig.scoring.body":
    "How many points each failed attempt adds; the score rises and escalates to the next challenge.",
  "tour.captchaConfig.widget.title": "Widget",
  "tour.captchaConfig.widget.body":
    "Choose how the captcha is presented to people: checkbox, invisible or direct challenge.",
  "tour.captchaConfig.gateway.title": "Gateway",
  "tour.captchaConfig.gateway.body":
    "To delegate to an external provider. If you do not use one, leave the sitekey empty; the provider's secret is never shown.",
  "tour.captchaConfig.riddles.title": "Riddle bank",
  "tour.captchaConfig.riddles.body":
    "Questions with write-only answers: once saved they cannot be read, only replaced or removed.",
  "tour.captchaConfig.save.title": "Review and save",
  "tour.captchaConfig.save.body":
    "Before saving you see a summary of changes and must give a reason. If another administrator changed something, the console warns you.",
  "tour.captchaEvents.list.title": "Site events",
  "tour.captchaEvents.list.body":
    "Every verification is recorded with its outcome, host and signals. Useful to investigate a specific block.",
  "tour.captchaEvents.filters.title": "Filter by outcome",
  "tour.captchaEvents.filters.body":
    "Tick the outcomes you want to see and narrow by host, range or IP to find patterns.",
  "tour.captchaAnalytics.overview.title": "Analytics",
  "tour.captchaAnalytics.overview.body":
    "Totals and series by period: how many challenges were issued, solved and failed.",
  "tour.captchaAnalytics.filters.title": "Segment",
  "tour.captchaAnalytics.filters.body":
    "Change the range, action, host or browser to compare. A spike of failures on one host often means abuse.",
  "tour.captchaIntegration.snippets.title": "Integrate into your site",
  "tour.captchaIntegration.snippets.body":
    "Ready-made snippets for React, Next.js, NestJS and Java with this site's sitekey. The secret is never shown: load it in the backend.",
  "tour.captchaIntegration.baseUrl.title": "Base URL",
  "tour.captchaIntegration.baseUrl.body":
    "The public Guardian URL the snippets will use. Adjust it if your site reaches Guardian through another domain.",
  "tour.emailRulesList.list.title": "Email rule sets",
  "tour.emailRulesList.list.body":
    "Each set decides which emails may sign up. Search, filter by mode or status, and open one to edit its rules.",
  "tour.emailRulesList.new.title": "Create a set",
  "tour.emailRulesList.new.body":
    "The code is unique and used by the API. The mode defines whether matches are allowed (allowlist) or rejected (denylist).",
  "tour.emailRulesDetail.detail.title": "Set details",
  "tour.emailRulesDetail.detail.body":
    "Summarizes mode, version and status, and lets you copy, export to CSV or change the mode.",
  "tour.emailRulesDetail.rules.title": "Rules",
  "tour.emailRulesDetail.rules.body":
    "They are evaluated by priority. A rule marked “ineffective” never applies because an earlier one already covers it.",
  "tour.emailRulesDetail.test.title": "Test an email",
  "tour.emailRulesDetail.test.body":
    "Type an email to see which rule decides it, even with the form's rule as a draft, without saving anything.",
  "tour.emailRulesImport.import.title": "Import rules",
  "tour.emailRulesImport.import.body":
    "Paste or upload a CSV, or copy from another set. You get a preview first; with errors nothing is applied (all or nothing).",
  "tour.emailRulesImport.export.title": "Export rules",
  "tour.emailRulesImport.export.body":
    "Downloads the rules as CSV in the same format the import accepts; cells are protected against formulas.",
  "help.mfa.policy":
    "Optional by default; required only if you set it. The strictest mode among tenant, role and client applies, and the allowed factors are the intersection of the three levels.",
  "help.oauth.appType":
    "Web: site, SPA or server (https redirects; http only to localhost outside production). Native: mobile or desktop app (RFC 8252): always a public client with PKCE, and it supports App Links / Universal Links (https), a custom scheme or loopback.",
  "help.oauth.nativeRedirects":
    "App Links (Android) and Universal Links (iOS) are https redirects verified by the operating system: the safest choice because only your app can open them. A custom scheme (com.example.app:/callback, reverse domain with at least one dot) can be claimed by another app installed on the device, which is why consent is asked. Loopback http://127.0.0.1 or http://[::1] (never localhost) suits desktop and CLI apps; the port is free.",
  "help.oauth.trusted":
    "First-party apps only: lets you skip consent even when the redirect is a custom scheme, which another app could claim. The change is audited.",
  "help.oauth.attestation":
    "Checks that credentials come from the official app on a recognized device (Play Integrity on Android, App Attest on iOS). Shadow verifies and audits without blocking: use it first. Enforced rejects whoever does not prove it. It raises the cost of a fake client but does not make it impossible; Play Integrity needs the Google service account configured on the server.",
  "help.about": "Help about {field}",
  "help.includeDeleted":
    "Also shows logically deleted items so you can restore them. Requires the audit permission.",
  "help.users.password":
    "Optional. If left empty, the person creates a password from the recovery link. It must meet the password policy.",
  "help.roles.privileged":
    "A privileged role needs a second administrator's approval when assigned, if maker-checker is on.",
  "help.roles.permissions":
    "Format resource:action, for example users:read. resource:* grants every action of the resource. One per line or comma-separated.",
  "help.clients.consumer": "The application or team that owns the client.",
  "help.clients.profile":
    "Applies shared rules, such as mandatory expiry or scope limits. Optional.",
  "help.webhooks.events":
    "Closed catalog: only these events exist. 'All user events' (user.*) also covers any added to the family later. A paused webhook gets no new events.",
  "help.webhooks.deliveries":
    "Each delivery is an attempt with retries and growing waits. When they run out it is 'failed' and can be redelivered. The receiver deduplicates by event id.",
  "help.webhooks.redeliver":
    "Creates a new delivery of the SAME event (same id): the receiver must ignore it if it already processed it.",
  "help.clients.modes":
    "How the client authenticates: api_key (static key), basic, client_credentials (OAuth) or signed (request signature).",
  "help.clients.scopes":
    "The client's permissions as domain:action, comma-separated. Leave empty to use the profile's.",
  "help.clients.expiry":
    "Date after which the client stops being valid. Set it on temporary credentials; some profiles require it.",
  "help.consumers.audience":
    "Identifier of the target API that this source's tokens accept (aud claim). It must match exactly.",
  "help.masterKeys.rotate":
    "Creates a new root key version. It does not activate by itself: another administrator must approve it in Approvals.",
  "help.captcha.hosts":
    "Domains where the widget is shown, comma-separated. A host that is not listed cannot verify challenges.",
  "help.captcha.pow":
    "Proof-of-work difficulty in bits. Each extra bit doubles the browser's average work.",
  "help.captcha.perFailure":
    "Risk points added by each failed attempt. More points reach harder challenges sooner.",
  "help.captcha.widgetMode":
    "How the captcha is presented: checkbox, invisible or direct. It affects friction for people.",
  "help.captcha.failover":
    "If the external provider does not respond, allows the local engine instead of blocking everyone.",
  "help.captcha.gateway":
    "External provider the challenge is delegated to. Its secret is loaded separately and never displayed here.",
  "help.emailRules.code":
    "Unique identifier of the set: lowercase letters, numbers and hyphens. Used by the API.",
  "help.emailRules.mode":
    "allowlist: only matching emails are accepted. denylist: matching emails are rejected and the rest pass.",
  "help.emailRules.pattern":
    "Depending on the operator: exact text, suffix (for example a domain), glob pattern (* and ?) or RE2 regular expression. Validated before saving.",
  "help.emailRules.alias":
    "deny: rejects emails with +tag (user+tag@domain) before evaluating the rules; stops one person from opening several accounts. allow: treats them like any other email.",
  "help.emailRules.csv":
    "One rule per line with the headers of the exported file. Cells starting with ' are read without that quote.",
  "export.button": "Export CSV",
  "export.busy": "Exporting…",
  "export.done": "Export ready: {count} rows.",
  "export.truncated":
    "Only the first {count} rows were exported (limit {max}). Narrow the filters to export the rest.",
  "export.col.emailVerified": "Email verified",
  "export.col.scopes": "Scopes",
  "export.col.changedColumns": "Changed columns",
  "roles.duplicateRow": "Duplicate {name}",
  "roles.duplicating":
    "Duplicating role {name}: review the name and permissions and create the copy. The original is not changed.",
  "roles.copyName": "Copy of {name}",
} as const satisfies { readonly [K in keyof typeof es]: string };

const pt = {
  "tour.start": "Ver tutorial",
  "tour.progress": "Passo {n} de {total}",
  "tour.next": "Próximo",
  "tour.prev": "Anterior",
  "tour.finish": "Concluir",
  "tour.skip": "Pular tutorial",
  "tour.users.list.title": "Usuários do tenant",
  "tour.users.list.body":
    "Aqui você vê todas as pessoas do tenant com seu status e último acesso. Pode ativar, inativar ou restaurar em cada linha.",
  "tour.users.export.title": "Exportar para CSV",
  "tour.users.export.body":
    "Baixa o que está filtrado na tela (até 10.000 linhas) em um arquivo que o Excel abre. Nunca inclui senhas nem segredos.",
  "tour.users.manage.title": "Gerenciar um usuário",
  "tour.users.manage.body":
    "Ao escolher um usuário você pode atribuir ou remover papéis. Atribuir um papel privilegiado pode ficar pendente de aprovação.",
  "tour.users.create.title": "Criar um usuário",
  "tour.users.create.body":
    "O e-mail basta. Sem senha inicial, a pessoa define a sua pelo link de recuperação.",
  "tour.roles.list.title": "Papéis do tenant",
  "tour.roles.list.body":
    "Cada papel agrupa permissões. Os papéis de sistema vêm com a plataforma e não podem ser excluídos nem duplicados.",
  "tour.roles.duplicate.title": "Duplicar um papel",
  "tour.roles.duplicate.body":
    "Preenche o formulário de criação com as permissões do papel original e o nome “Cópia de …”. Revise e crie a cópia.",
  "tour.roles.export.title": "Exportar para CSV",
  "tour.roles.export.body":
    "Baixa os papéis filtrados com suas permissões (separadas por espaço) para revisão ou auditoria em outro lugar.",
  "tour.roles.create.title": "Criar um papel",
  "tour.roles.create.body":
    "As permissões têm a forma recurso:ação; recurso:* concede todas. Cole uma por linha ou separadas por vírgula.",
  "tour.roles.privileged.title": "Papéis privilegiados",
  "tour.roles.privileged.body":
    "Se o maker-checker estiver ativo, atribuir um papel privilegiado precisa da aprovação de um segundo administrador.",
  "tour.clients.list.title": "API clients",
  "tour.clients.list.body":
    "São as credenciais das integrações máquina a máquina. Cada uma pertence a um consumer e tem seus modos de autenticação e scopes.",
  "tour.clients.export.title": "Exportar para CSV",
  "tour.clients.export.body":
    "Baixa os metadados dos clients filtrados. Segredos e API keys nunca são incluídos: aparecem uma única vez ao criá-los.",
  "tour.clients.profiles.title": "Perfis",
  "tour.clients.profiles.body":
    "Um perfil define regras comuns (por exemplo, validade obrigatória) que valem para os clients que o usam.",
  "tour.clients.create.title": "Criar um client",
  "tour.clients.create.body":
    "Escolha o consumer dono, um perfil opcional, os modos de autenticação permitidos e os scopes. O segredo aparece uma única vez.",
  "tour.clients.modes.title": "Modos de autenticação",
  "tour.clients.modes.body":
    "Marque só o que a integração precisa: api_key, basic, client_credentials ou assinado. Menos modos, menos superfície de ataque.",
  "tour.clients.credentials.title": "Credenciais",
  "tour.clients.credentials.body":
    "Aqui você regenera, rotaciona com tolerância ou revoga as credenciais do client escolhido. A rotação com tolerância mantém a anterior válida por um tempo.",
  "tour.consumers.list.title": "Consumers",
  "tour.consumers.list.body":
    "Um consumer representa a aplicação ou equipe que consome suas APIs; agrupa seus API clients.",
  "tour.consumers.sources.title": "Fontes M2M",
  "tour.consumers.sources.body":
    "Uma fonte declara qual audiência o tenant aceita para tokens de integrações máquina a máquina.",
  "tour.masterKeys.list.title": "Master keys",
  "tour.masterKeys.list.body":
    "São as versões da chave raiz que protege os segredos guardados. Você vê o estado e o KCV para verificá-las sem expor o material.",
  "tour.masterKeys.rotate.title": "Rotacionar e verificar",
  "tour.masterKeys.rotate.body":
    "Rotacionar cria uma versão pendente que um segundo administrador aprova em Aprovações, conferindo o KCV. Exige reautenticação.",
  "tour.captchaList.sites.title": "Sites de captcha",
  "tour.captchaList.sites.body":
    "Cada site tem sua sitekey pública, hosts permitidos e segredo. Em “Configurar” você ajusta os desafios, eventos e a integração.",
  "tour.captchaList.new.title": "Criar um site",
  "tour.captchaList.new.body":
    "Informe um nome e os hosts onde o widget será exibido. O segredo aparece uma única vez.",
  "tour.captchaConfig.ladder.title": "Escada de desafios",
  "tour.captchaConfig.ladder.body":
    "Define qual desafio aparece para cada pontuação de risco: quanto mais suspeito, mais difícil. O primeiro degrau começa em 0.",
  "tour.captchaConfig.pow.title": "Prova de trabalho",
  "tour.captchaConfig.pow.body":
    "Os bits definem quanto trabalho o navegador deve fazer. Mais bits seguram mais os bots, mas também atrasam as pessoas.",
  "tour.captchaConfig.scoring.title": "Pontuação de risco",
  "tour.captchaConfig.scoring.body":
    "Quantos pontos cada tentativa falha soma; a pontuação sobe e escala para o próximo desafio.",
  "tour.captchaConfig.widget.title": "Widget",
  "tour.captchaConfig.widget.body":
    "Escolha como o captcha é apresentado às pessoas: caixa de seleção, invisível ou desafio direto.",
  "tour.captchaConfig.gateway.title": "Gateway",
  "tour.captchaConfig.gateway.body":
    "Para delegar a um provedor externo. Se não usa, deixe a sitekey vazia; o segredo do provedor nunca é exibido.",
  "tour.captchaConfig.riddles.title": "Banco de adivinhas",
  "tour.captchaConfig.riddles.body":
    "Perguntas com respostas somente de escrita: depois de salvas não podem ser lidas, apenas substituídas ou removidas.",
  "tour.captchaConfig.save.title": "Revisar e salvar",
  "tour.captchaConfig.save.body":
    "Antes de salvar você vê um resumo das mudanças e deve informar o motivo. Se outro administrador alterou algo, o console avisa.",
  "tour.captchaEvents.list.title": "Eventos do site",
  "tour.captchaEvents.list.body":
    "Cada verificação fica registrada com resultado, host e sinais. Serve para investigar um bloqueio específico.",
  "tour.captchaEvents.filters.title": "Filtros por resultado",
  "tour.captchaEvents.filters.body":
    "Marque os resultados que quer ver e restrinja por host, período ou IP para encontrar padrões.",
  "tour.captchaAnalytics.overview.title": "Analytics",
  "tour.captchaAnalytics.overview.body":
    "Totais e séries por período: quantos desafios foram emitidos, resolvidos e falharam.",
  "tour.captchaAnalytics.filters.title": "Segmentar",
  "tour.captchaAnalytics.filters.body":
    "Mude o período, a ação, o host ou o navegador para comparar. Um pico de falhas em um host costuma indicar abuso.",
  "tour.captchaIntegration.snippets.title": "Integração no seu site",
  "tour.captchaIntegration.snippets.body":
    "Trechos prontos para React, Next.js, NestJS e Java com a sitekey deste site. O segredo nunca é exibido: carregue-o no backend.",
  "tour.captchaIntegration.baseUrl.title": "URL base",
  "tour.captchaIntegration.baseUrl.body":
    "É a URL pública do Guardian que os trechos usarão. Ajuste se o seu site acessa por outro domínio.",
  "tour.emailRulesList.list.title": "Conjuntos de regras de e-mail",
  "tour.emailRulesList.list.body":
    "Cada conjunto decide quais e-mails podem se cadastrar. Pesquise, filtre por modo ou estado e abra um para editar suas regras.",
  "tour.emailRulesList.new.title": "Criar um conjunto",
  "tour.emailRulesList.new.body":
    "O código é único e usado pela API. O modo define se o que coincide é permitido (allowlist) ou rejeitado (denylist).",
  "tour.emailRulesDetail.detail.title": "Detalhe do conjunto",
  "tour.emailRulesDetail.detail.body":
    "Resume modo, versão e estado, e permite copiar, exportar para CSV ou mudar o modo.",
  "tour.emailRulesDetail.rules.title": "Regras",
  "tour.emailRulesDetail.rules.body":
    "São avaliadas por prioridade. Uma regra marcada “sem efeito” nunca se aplica porque uma anterior já a cobre.",
  "tour.emailRulesDetail.test.title": "Testar um e-mail",
  "tour.emailRulesDetail.test.body":
    "Digite um e-mail para ver qual regra o decide, até com a regra do formulário como rascunho, sem salvar nada.",
  "tour.emailRulesImport.import.title": "Importar regras",
  "tour.emailRulesImport.import.body":
    "Cole ou envie um CSV, ou copie de outro conjunto. Primeiro você vê uma prévia; com erros nada é aplicado (tudo ou nada).",
  "tour.emailRulesImport.export.title": "Exportar regras",
  "tour.emailRulesImport.export.body":
    "Baixa as regras em CSV no mesmo formato que a importação aceita; as células são protegidas contra fórmulas.",
  "help.mfa.policy":
    "Opcional por padrão; obrigatório somente se você marcar. Vale o modo mais estrito entre tenant, papel e cliente, e os fatores permitidos são a interseção dos três níveis.",
  "help.oauth.appType":
    "Web: site, SPA ou servidor (redirects https; http somente para localhost fora de produção). Nativa: app móvel ou desktop (RFC 8252): sempre cliente público com PKCE, e aceita App Links / Universal Links (https), esquema próprio ou loopback.",
  "help.oauth.nativeRedirects":
    "App Links (Android) e Universal Links (iOS) são redirects https verificados pelo sistema operacional: são o mais seguro porque só o seu app pode abri-los. O esquema próprio (com.example.app:/callback, domínio reverso com pelo menos um ponto) pode ser reivindicado por outro app instalado no dispositivo: por isso se pede consentimento. O loopback http://127.0.0.1 ou http://[::1] (nunca localhost) serve para desktop e CLI; a porta é livre.",
  "help.oauth.trusted":
    "Somente para apps próprios: permite não pedir consentimento mesmo que o redirect seja um esquema próprio, que outro app poderia reivindicar. A alteração fica auditada.",
  "help.oauth.attestation":
    "Verifica se as credenciais vêm do app oficial em um dispositivo reconhecido (Play Integrity no Android, App Attest no iOS). Sombra verifica e audita sem bloquear: use-a primeiro. Obrigatória rejeita quem não comprovar. Aumenta o custo de um cliente falso, mas não o torna impossível; o Play Integrity precisa da conta de serviço do Google configurada no servidor.",
  "help.about": "Ajuda sobre {field}",
  "help.includeDeleted":
    "Mostra também o que foi excluído logicamente, para poder restaurá-lo. Exige a permissão de auditoria.",
  "help.users.password":
    "Opcional. Se ficar vazia, a pessoa cria a senha pelo link de recuperação. Deve cumprir a política de senhas.",
  "help.roles.privileged":
    "Um papel privilegiado precisa da aprovação de um segundo administrador ao ser atribuído, se o maker-checker estiver ativo.",
  "help.roles.permissions":
    "Formato recurso:ação, por exemplo users:read. recurso:* concede todas as ações do recurso. Uma por linha ou separadas por vírgula.",
  "help.clients.consumer": "A aplicação ou equipe dona do client.",
  "help.clients.profile":
    "Aplica regras comuns, como validade obrigatória ou limites de scopes. É opcional.",
  "help.webhooks.events":
    "Catálogo fechado: só estes eventos existem. 'Todos os de usuário' (user.*) cobre também os que forem adicionados à família. Um webhook pausado não recebe eventos novos.",
  "help.webhooks.deliveries":
    "Cada entrega é uma tentativa com novas tentativas e espera crescente. Se acabarem fica 'falhou' e pode ser reentregue. O receptor deduplica pelo id do evento.",
  "help.webhooks.redeliver":
    "Cria uma nova entrega do MESMO evento (mesmo id): o receptor deve ignorá-lo se já o processou.",
  "help.clients.modes":
    "Como o client se autentica: api_key (chave estática), basic, client_credentials (OAuth) ou signed (assinatura da requisição).",
  "help.clients.scopes":
    "Permissões do client no formato domínio:ação, separadas por vírgula. Deixe vazio para usar as do perfil.",
  "help.clients.expiry":
    "Data em que o client deixa de ser válido. Convém definir em credenciais temporárias; alguns perfis exigem.",
  "help.consumers.audience":
    "Identificador da API de destino que os tokens desta fonte aceitam (claim aud). Deve coincidir exatamente.",
  "help.masterKeys.rotate":
    "Cria uma nova versão da chave raiz. Não ativa sozinha: outro administrador deve aprová-la em Aprovações.",
  "help.captcha.hosts":
    "Domínios onde o widget é exibido, separados por vírgula. Um host não listado não poderá verificar desafios.",
  "help.captcha.pow":
    "Dificuldade da prova de trabalho em bits. Cada bit a mais dobra o trabalho médio do navegador.",
  "help.captcha.perFailure":
    "Pontos de risco que cada tentativa falha soma. Com mais pontos chega-se antes a desafios mais difíceis.",
  "help.captcha.widgetMode":
    "Como o captcha é apresentado: caixa de seleção, invisível ou direto. Afeta o atrito para as pessoas.",
  "help.captcha.failover":
    "Se o provedor externo não responder, permite usar o motor local em vez de bloquear todos.",
  "help.captcha.gateway":
    "Provedor externo ao qual o desafio é delegado. Seu segredo é carregado à parte e nunca é exibido aqui.",
  "help.emailRules.code":
    "Identificador único do conjunto: minúsculas, números e hífens. É usado pela API.",
  "help.emailRules.mode":
    "allowlist: só são aceitos os e-mails que coincidem. denylist: os que coincidem são rejeitados e os demais passam.",
  "help.emailRules.pattern":
    "Conforme o operador: texto exato, sufixo (por exemplo um domínio), padrão glob (* e ?) ou expressão regular RE2. É validado antes de salvar.",
  "help.emailRules.alias":
    "deny: rejeita e-mails com +etiqueta (usuario+etiqueta@dominio) antes de avaliar as regras; evita que a mesma pessoa abra várias contas. allow: trata como qualquer outro e-mail.",
  "help.emailRules.csv":
    "Uma regra por linha com os cabeçalhos do arquivo exportado. Células que começam com ' são lidas sem essa aspa.",
  "export.button": "Exportar CSV",
  "export.busy": "Exportando…",
  "export.done": "Exportação pronta: {count} linhas.",
  "export.truncated":
    "Apenas as primeiras {count} linhas foram exportadas (limite de {max}). Restrinja os filtros para exportar o restante.",
  "export.col.emailVerified": "E-mail verificado",
  "export.col.scopes": "Scopes",
  "export.col.changedColumns": "Colunas alteradas",
  "roles.duplicateRow": "Duplicar {name}",
  "roles.duplicating":
    "Duplicando o papel {name}: revise o nome e as permissões e crie a cópia. O original não muda.",
  "roles.copyName": "Cópia de {name}",
} as const satisfies { readonly [K in keyof typeof es]: string };

export const help: Pack<typeof es> = { es, en, pt };
