// Textos de "Documentos legales" (oleada 19d): términos de servicio y política de privacidad
// versionados por tenant, su aceptación en el login, ayudas (InfoTip) y el tutorial.
import type { Pack } from "./pack";

const es = {
  "route.legal": "Documentos legales",
  "legal.type.terms": "Términos de servicio",
  "legal.type.privacy": "Política de privacidad",
  "legal.intro":
    "Cada cambio es una versión nueva: publicar no borra ni edita las anteriores. Una versión obligatoria vigente se exige en el login a quien todavía no la aceptó.",
  "legal.caption": "Documentos legales de {tenant}",
  "legal.col.type": "Documento",
  "legal.col.version": "Versión",
  "legal.col.required": "Obligatorio",
  "legal.col.effectiveFrom": "Vigente desde",
  "legal.col.state": "Estado",
  "legal.col.accepted": "Aceptaciones",
  "legal.col.actions": "Acciones",
  "legal.col.person": "Persona",
  "legal.col.acceptedAt": "Aceptó el",
  "legal.col.via": "Cómo",
  "legal.required.yes": "Sí (bloquea el login)",
  "legal.required.no": "No (informativo)",
  "legal.state.current": "Vigente",
  "legal.state.scheduled": "Programada",
  "legal.state.superseded": "Reemplazada",
  "legal.via.login": "Inicio de sesión",
  "legal.via.register": "Alta de cuenta",
  "legal.viewAcceptances": "Ver quién aceptó la versión {version}",
  "legal.exportCsv": "Exportar CSV de la versión {version}",
  "legal.deleteLabel": "Borrar la versión {version}",
  "legal.restoreLabel": "Restaurar la versión {version}",
  "legal.deleted": "Versión borrada: deja de contar para el login.",
  "legal.restored": "Versión restaurada.",
  "legal.exported": "CSV descargado: la exportación quedó auditada.",
  "legal.published": "Versión publicada.",
  "legal.new": "Publicar una versión nueva",
  "legal.newHint":
    "Publicar pide confirmar con MFA. El número de versión lo asigna el servidor y no se puede editar después.",
  "legal.field.type": "Documento",
  "legal.field.required": "Obligatorio (bloquea el login hasta aceptarlo)",
  "legal.field.effectiveFrom": "Vigente desde (opcional)",
  "legal.field.effectiveFromHint": "Vacío = desde ahora. Una fecha futura programa la versión.",
  "legal.field.url": "Enlace al documento ({lang})",
  "legal.field.urlHint": "Solo https. Se abre en una pestaña nueva.",
  "legal.field.text": "Texto corto ({lang}, opcional)",
  "legal.lang.es": "Español",
  "legal.lang.en": "Inglés",
  "legal.lang.pt": "Portugués",
  "legal.publish": "Publicar versión",
  "legal.acceptancesTitle": "Quién aceptó la versión {version}",
  "legal.acceptancesCaption": "Aceptaciones de la versión {version}",
  "help.legal.type":
    "Cada tipo tiene su propia numeración. La versión vigente de cada tipo es la más alta cuya fecha de vigencia ya pasó.",
  "help.legal.required":
    "Obligatorio: nadie obtiene un código de autorización sin aceptar la versión vigente. Informativo: solo se muestra.",
  "help.legal.effective":
    "Hasta que llegue la fecha sigue vigente la versión anterior. La fecha no puede ser anterior a la de la última versión del mismo tipo.",
  "help.legal.content":
    "Cargá un enlace https y/o un texto corto por idioma, al menos uno. Si falta el idioma de la persona se muestra otro disponible. Los textos se muestran como texto plano.",
  "tour.legal.list.title": "Versiones publicadas",
  "tour.legal.list.body":
    "Acá ves cada versión con su vigencia y cuántas personas la aceptaron. Las anteriores quedan como evidencia.",
  "tour.legal.publish.title": "Publicar una versión",
  "tour.legal.publish.body":
    "Cargá el enlace y/o el texto por idioma. Una versión obligatoria se pedirá en el próximo inicio de sesión de cada persona.",
  "tour.legal.acceptances.title": "Quién aceptó",
  "tour.legal.acceptances.body":
    "Con permiso específico ves las personas de una versión y podés exportar el CSV, que queda auditado.",
} as const;

const en: Pack<typeof es>["en"] = {
  "route.legal": "Legal documents",
  "legal.type.terms": "Terms of service",
  "legal.type.privacy": "Privacy policy",
  "legal.intro":
    "Every change is a new version: publishing never deletes or edits earlier ones. A current required version is enforced at sign-in for anyone who has not accepted it yet.",
  "legal.caption": "Legal documents of {tenant}",
  "legal.col.type": "Document",
  "legal.col.version": "Version",
  "legal.col.required": "Required",
  "legal.col.effectiveFrom": "Effective from",
  "legal.col.state": "State",
  "legal.col.accepted": "Acceptances",
  "legal.col.actions": "Actions",
  "legal.col.person": "Person",
  "legal.col.acceptedAt": "Accepted on",
  "legal.col.via": "How",
  "legal.required.yes": "Yes (blocks sign-in)",
  "legal.required.no": "No (informative)",
  "legal.state.current": "Current",
  "legal.state.scheduled": "Scheduled",
  "legal.state.superseded": "Superseded",
  "legal.via.login": "Sign-in",
  "legal.via.register": "Account sign-up",
  "legal.viewAcceptances": "See who accepted version {version}",
  "legal.exportCsv": "Export CSV of version {version}",
  "legal.deleteLabel": "Delete version {version}",
  "legal.restoreLabel": "Restore version {version}",
  "legal.deleted": "Version deleted: it no longer counts for sign-in.",
  "legal.restored": "Version restored.",
  "legal.exported": "CSV downloaded: the export was audited.",
  "legal.published": "Version published.",
  "legal.new": "Publish a new version",
  "legal.newHint":
    "Publishing asks for MFA confirmation. The server assigns the version number and it cannot be edited afterwards.",
  "legal.field.type": "Document",
  "legal.field.required": "Required (blocks sign-in until accepted)",
  "legal.field.effectiveFrom": "Effective from (optional)",
  "legal.field.effectiveFromHint": "Empty = starting now. A future date schedules the version.",
  "legal.field.url": "Link to the document ({lang})",
  "legal.field.urlHint": "https only. It opens in a new tab.",
  "legal.field.text": "Short text ({lang}, optional)",
  "legal.lang.es": "Spanish",
  "legal.lang.en": "English",
  "legal.lang.pt": "Portuguese",
  "legal.publish": "Publish version",
  "legal.acceptancesTitle": "Who accepted version {version}",
  "legal.acceptancesCaption": "Acceptances of version {version}",
  "help.legal.type":
    "Each type has its own numbering. The current version of a type is the highest one whose effective date has passed.",
  "help.legal.required":
    "Required: nobody gets an authorization code without accepting the current version. Informative: shown only.",
  "help.legal.effective":
    "Until the date arrives the previous version stays current. The date cannot be earlier than that of the latest version of the same type.",
  "help.legal.content":
    "Provide an https link and/or a short text per language, at least one. If the person's language is missing another available one is shown. Texts are rendered as plain text.",
  "tour.legal.list.title": "Published versions",
  "tour.legal.list.body":
    "Each version shows its effective date and how many people accepted it. Earlier ones stay as evidence.",
  "tour.legal.publish.title": "Publish a version",
  "tour.legal.publish.body":
    "Provide the link and/or text per language. A required version is asked at each person's next sign-in.",
  "tour.legal.acceptances.title": "Who accepted",
  "tour.legal.acceptances.body":
    "With a specific permission you see the people of a version and can export the CSV, which is audited.",
};

const pt: Pack<typeof es>["pt"] = {
  "route.legal": "Documentos legais",
  "legal.type.terms": "Termos de serviço",
  "legal.type.privacy": "Política de privacidade",
  "legal.intro":
    "Cada mudança é uma versão nova: publicar nunca apaga nem edita as anteriores. Uma versão obrigatória vigente é exigida no login de quem ainda não a aceitou.",
  "legal.caption": "Documentos legais de {tenant}",
  "legal.col.type": "Documento",
  "legal.col.version": "Versão",
  "legal.col.required": "Obrigatório",
  "legal.col.effectiveFrom": "Vigente desde",
  "legal.col.state": "Estado",
  "legal.col.accepted": "Aceites",
  "legal.col.actions": "Ações",
  "legal.col.person": "Pessoa",
  "legal.col.acceptedAt": "Aceitou em",
  "legal.col.via": "Como",
  "legal.required.yes": "Sim (bloqueia o login)",
  "legal.required.no": "Não (informativo)",
  "legal.state.current": "Vigente",
  "legal.state.scheduled": "Programada",
  "legal.state.superseded": "Substituída",
  "legal.via.login": "Login",
  "legal.via.register": "Cadastro de conta",
  "legal.viewAcceptances": "Ver quem aceitou a versão {version}",
  "legal.exportCsv": "Exportar CSV da versão {version}",
  "legal.deleteLabel": "Apagar a versão {version}",
  "legal.restoreLabel": "Restaurar a versão {version}",
  "legal.deleted": "Versão apagada: deixa de contar para o login.",
  "legal.restored": "Versão restaurada.",
  "legal.exported": "CSV baixado: a exportação foi auditada.",
  "legal.published": "Versão publicada.",
  "legal.new": "Publicar uma versão nova",
  "legal.newHint":
    "Publicar pede confirmação com MFA. O número da versão é atribuído pelo servidor e não pode ser editado depois.",
  "legal.field.type": "Documento",
  "legal.field.required": "Obrigatório (bloqueia o login até aceitar)",
  "legal.field.effectiveFrom": "Vigente desde (opcional)",
  "legal.field.effectiveFromHint": "Vazio = a partir de agora. Uma data futura programa a versão.",
  "legal.field.url": "Link do documento ({lang})",
  "legal.field.urlHint": "Somente https. Abre em uma nova aba.",
  "legal.field.text": "Texto curto ({lang}, opcional)",
  "legal.lang.es": "Espanhol",
  "legal.lang.en": "Inglês",
  "legal.lang.pt": "Português",
  "legal.publish": "Publicar versão",
  "legal.acceptancesTitle": "Quem aceitou a versão {version}",
  "legal.acceptancesCaption": "Aceites da versão {version}",
  "help.legal.type":
    "Cada tipo tem a sua numeração. A versão vigente de um tipo é a mais alta cuja data de vigência já passou.",
  "help.legal.required":
    "Obrigatório: ninguém obtém um código de autorização sem aceitar a versão vigente. Informativo: apenas exibido.",
  "help.legal.effective":
    "Até a data chegar a versão anterior continua vigente. A data não pode ser anterior à da última versão do mesmo tipo.",
  "help.legal.content":
    "Informe um link https e/ou um texto curto por idioma, ao menos um. Se faltar o idioma da pessoa, outro disponível é exibido. Os textos são exibidos como texto simples.",
  "tour.legal.list.title": "Versões publicadas",
  "tour.legal.list.body":
    "Aqui você vê cada versão com a vigência e quantas pessoas a aceitaram. As anteriores ficam como evidência.",
  "tour.legal.publish.title": "Publicar uma versão",
  "tour.legal.publish.body":
    "Informe o link e/ou o texto por idioma. Uma versão obrigatória será pedida no próximo login de cada pessoa.",
  "tour.legal.acceptances.title": "Quem aceitou",
  "tour.legal.acceptances.body":
    "Com permissão específica você vê as pessoas de uma versão e pode exportar o CSV, que fica auditado.",
};

export const legal: Pack<typeof es> = { es, en, pt };
