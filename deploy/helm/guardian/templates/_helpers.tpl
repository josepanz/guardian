{{/* Nombre corto del chart. */}}
{{- define "guardian.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* Prefijo de los recursos: el release (o fullnameOverride). */}}
{{- define "guardian.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* Nombre de un recurso de componente. Uso: include "guardian.cname" (dict "ctx" . "c" "auth-server") */}}
{{- define "guardian.cname" -}}
{{- printf "%s-%s" (include "guardian.fullname" .ctx) .c | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "guardian.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* Etiquetas comunes. Uso: include "guardian.labels" (dict "ctx" . "c" "auth-server") */}}
{{- define "guardian.labels" -}}
helm.sh/chart: {{ include "guardian.chart" .ctx }}
{{ include "guardian.selectorLabels" . }}
app.kubernetes.io/version: {{ .ctx.Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .ctx.Release.Service }}
app.kubernetes.io/part-of: guardian
{{- end -}}

{{- define "guardian.selectorLabels" -}}
app.kubernetes.io/name: {{ include "guardian.name" .ctx }}
app.kubernetes.io/instance: {{ .ctx.Release.Name }}
app.kubernetes.io/component: {{ .c }}
{{- end -}}

{{/* Imagen: registry/repositorio:tag (tag por defecto = appVersion), con digest opcional. Uso: include "guardian.image" (dict "ctx" . "image" .Values.authServer.image) */}}
{{- define "guardian.image" -}}
{{- $tag := default (default .ctx.Chart.AppVersion .ctx.Values.image.tag) .image.tag -}}
{{- if eq $tag "latest" -}}
{{- fail "image.tag=latest no esta permitido: usa un tag de version explicito" -}}
{{- end -}}
{{- $ref := printf "%s/%s:%s" (trimSuffix "/" .ctx.Values.image.registry) .image.repository $tag -}}
{{- if .image.digest -}}
{{- printf "%s@%s" $ref .image.digest -}}
{{- else -}}
{{- $ref -}}
{{- end -}}
{{- end -}}

{{- define "guardian.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "guardian.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/* Secret con GUARDIAN_DATABASE_URL, GUARDIAN_REDIS_URL, etc. Falla si no hay ninguna fuente. */}}
{{- define "guardian.secretName" -}}
{{- if .Values.secrets.existingSecret -}}
{{- .Values.secrets.existingSecret -}}
{{- else if or .Values.secrets.create .Values.secrets.externalSecret.enabled -}}
{{- printf "%s-secrets" (include "guardian.fullname" .) -}}
{{- else -}}
{{- fail "Falta el Secret: define secrets.existingSecret (recomendado), secrets.externalSecret.enabled o secrets.create" -}}
{{- end -}}
{{- end -}}

{{/* Secret con las master keys como archivos (providers file y db). */}}
{{- define "guardian.masterKeysSecretName" -}}
{{- if .Values.masterKey.existingSecret -}}
{{- .Values.masterKey.existingSecret -}}
{{- else if .Values.masterKey.externalSecret.enabled -}}
{{- printf "%s-master-keys" (include "guardian.fullname" .) -}}
{{- else if .Values.secrets.create -}}
{{- printf "%s-master-keys" (include "guardian.fullname" .) -}}
{{- else -}}
{{- fail "masterKey.provider=file|db requiere masterKey.existingSecret, masterKey.externalSecret.enabled o secrets.create con secrets.masterKeys" -}}
{{- end -}}
{{- end -}}

{{- define "guardian.usesMasterKeyFiles" -}}
{{- if or (eq .Values.masterKey.provider "file") (eq .Values.masterKey.provider "db") -}}true{{- end -}}
{{- end -}}

{{/* Replicas efectivas del servidor (con HPA, el maximo). */}}
{{- define "guardian.serverMaxReplicas" -}}
{{- if include "guardian.isStandalone" . -}}
{{- .Values.standalone.replicaCount -}}
{{- else if .Values.authServer.autoscaling.enabled -}}
{{- .Values.authServer.autoscaling.maxReplicas -}}
{{- else -}}
{{- .Values.authServer.replicaCount -}}
{{- end -}}
{{- end -}}

{{/* Validaciones que fallan el render con un mensaje claro. Se incluye desde serviceaccount.yaml. */}}
{{- define "guardian.validate" -}}
{{- if not (has .Values.topology (list "split" "standalone")) -}}
{{- fail "topology debe ser split o standalone" -}}
{{- end -}}
{{- if not (has .Values.masterKey.provider (list "file" "db" "env")) -}}
{{- fail "masterKey.provider debe ser file, db o env" -}}
{{- end -}}
{{- range $k, $v := dict "issuerUrl" .Values.config.issuerUrl "loginUiUrl" .Values.config.loginUiUrl "adminConsoleUrl" .Values.config.adminConsoleUrl -}}
{{- if not (hasPrefix "https://" $v) -}}
{{- fail (printf "config.%s es obligatoria y debe ser https:// (sin barra final)" $k) -}}
{{- end -}}
{{- if hasSuffix "/" $v -}}
{{- fail (printf "config.%s no admite barra final" $k) -}}
{{- end -}}
{{- end -}}
{{- if and (eq .Values.masterKey.provider "env") (not .Values.masterKey.allowEnvInProduction) -}}
{{- fail "masterKey.provider=env exige masterKey.allowEnvInProduction=true (la master key por variable de entorno no se recomienda en produccion: usa file)" -}}
{{- end -}}
{{- if and (gt (int (include "guardian.serverMaxReplicas" .)) 1) (not .Values.redis.enabled) -}}
{{- fail "mas de una replica del servidor requiere Redis: define redis.enabled=true y GUARDIAN_REDIS_URL en el Secret (rate limit, feed de revocaciones y anti-replay compartidos)" -}}
{{- end -}}
{{- if and .Values.redis.enabled .Values.secrets.create (not .Values.secrets.values.redisUrl) -}}
{{- fail "redis.enabled con secrets.create requiere secrets.values.redisUrl" -}}
{{- end -}}
{{- if and (include "guardian.isStandalone" .) .Values.authServer.autoscaling.enabled -}}
{{- fail "authServer.autoscaling aplica solo a topology=split" -}}
{{- end -}}
{{- if and (eq .Values.config.notify.emailProviders "smtp") (or (not .Values.config.notify.emailFrom) (not .Values.config.notify.smtp.host)) -}}
{{- fail "config.notify.emailFrom y config.notify.smtp.host son obligatorios con emailProviders=smtp (el correo de verificacion y recuperacion es obligatorio en produccion)" -}}
{{- end -}}
{{- if .Values.seed.enabled -}}
{{- if or (not .Values.seed.adminEmail) (not .Values.seed.existingSecret) -}}
{{- fail "seed.enabled requiere seed.adminEmail y seed.existingSecret (Secret con la clave admin-password)" -}}
{{- end -}}
{{- end -}}
{{- if and .Values.ingress.enabled (not (include "guardian.isStandalone" .)) -}}
{{- $hosts := list (include "guardian.host" .Values.config.issuerUrl) (include "guardian.host" .Values.config.loginUiUrl) (include "guardian.host" .Values.config.adminConsoleUrl) -}}
{{- if ne (len (uniq $hosts)) 3 -}}
{{- fail "con topology=split e ingress los tres hosts (issuerUrl, loginUiUrl, adminConsoleUrl) deben ser distintos" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "guardian.isStandalone" -}}
{{- if eq .Values.topology "standalone" -}}true{{- end -}}
{{- end -}}

{{/* Los recursos de apoyo (Secret, ExternalSecret) son hooks pre-install cuando hay Job de migracion: el Job los necesita antes de que existan los recursos normales. */}}
{{- define "guardian.secretHookAnnotations" -}}
{{- if and (not (include "guardian.isStandalone" .)) .Values.migration.enabled -}}
helm.sh/hook: pre-install,pre-upgrade
helm.sh/hook-weight: "-10"
helm.sh/hook-delete-policy: before-hook-creation
{{- end -}}
{{- end -}}

{{/* Contexto de seguridad del pod y del contenedor (no root, filesystem de solo lectura). Uso: include "guardian.containerSecurityContext" . */}}
{{- define "guardian.containerSecurityContext" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
runAsNonRoot: true
capabilities:
  drop: [ALL]
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{/* Variables comunes de scheduling. */}}
{{- define "guardian.scheduling" -}}
{{- with .Values.scheduling.nodeSelector }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.scheduling.tolerations }}
tolerations:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.scheduling.affinity }}
affinity:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

{{- define "guardian.imagePullSecrets" -}}
{{- with .Values.imagePullSecrets }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

{{/* Hostname de una URL publica (https://host[:puerto]). */}}
{{- define "guardian.host" -}}
{{- (urlParse .).hostname -}}
{{- end -}}

{{/* ServiceAccount de los Jobs hook pre-install: el SA normal aun no existe, se usa el `default` (sin token). */}}
{{- define "guardian.hookServiceAccountName" -}}
{{- if .Values.serviceAccount.create -}}default{{- else -}}{{ include "guardian.serviceAccountName" . }}{{- end -}}
{{- end -}}

{{- define "guardian.podSecurityContext" -}}
runAsNonRoot: true
runAsUser: {{ .uid }}
runAsGroup: {{ .uid }}
{{- if .fsGroup }}
fsGroup: {{ .uid }}
{{- end }}
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{/* Spread por nodo. Uso: include "guardian.spread" (dict "ctx" . "c" "auth-server" "replicas" 2) */}}
{{- define "guardian.spread" -}}
{{- if and .ctx.Values.scheduling.topologySpread (gt (int .replicas) 1) }}
topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: kubernetes.io/hostname
    whenUnsatisfiable: ScheduleAnyway
    labelSelector:
      matchLabels:
        {{- include "guardian.selectorLabels" . | nindent 8 }}
{{- end }}
{{- end -}}

{{/* envFrom comun del servidor (ConfigMap no secreto + Secret). */}}
{{- define "guardian.serverEnvFrom" -}}
envFrom:
  - configMapRef:
      name: {{ include "guardian.fullname" . }}-config
  - secretRef:
      name: {{ include "guardian.secretName" . }}
{{- end -}}

{{- define "guardian.serverMounts" -}}
- name: tmp
  mountPath: /tmp
{{- if include "guardian.usesMasterKeyFiles" . }}
- name: master-keys
  mountPath: {{ .Values.masterKey.mountPath }}
  readOnly: true
{{- end }}
{{- end -}}

{{- define "guardian.serverVolumes" -}}
- name: tmp
  emptyDir:
    sizeLimit: 64Mi
{{- if include "guardian.usesMasterKeyFiles" . }}
- name: master-keys
  secret:
    secretName: {{ include "guardian.masterKeysSecretName" . }}
    defaultMode: 0440
{{- end }}
{{- end -}}
