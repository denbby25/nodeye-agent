{{- range $result := . -}}
  {{- range $finding := $result.Vulnerabilities -}}
    {{- mustToJson (dict "ecosystem" $result.Type "finding" (dict
      "VulnerabilityID" $finding.VulnerabilityID
      "PkgName" $finding.PkgName
      "InstalledVersion" $finding.InstalledVersion
      "FixedVersion" $finding.FixedVersion
      "Severity" $finding.Severity)) -}}
    {{- "\n" -}}
  {{- end -}}
{{- end -}}
