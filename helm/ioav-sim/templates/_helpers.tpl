{{/*
Common labels
*/}}
{{- define "ioav-sim.labels" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Full name
*/}}
{{- define "ioav-sim.fullname" -}}
{{ .Release.Name }}-{{ .Chart.Name }}
{{- end }}
