{{- range $result := . -}}
  {{- range $package := $result.Packages -}}
    {{- mustToJson (dict "kind" "package" "ecosystem" $result.Type
      "name" $package.Name "version" $package.Version) -}}
    {{- "\n" -}}
  {{- end -}}
  {{- range $finding := $result.Vulnerabilities -}}
    {{- mustToJson (dict "kind" "finding" "ecosystem" $result.Type "finding" (dict
      "VulnerabilityID" $finding.VulnerabilityID
      "PkgName" $finding.PkgName
      "InstalledVersion" $finding.InstalledVersion
      "FixedVersion" $finding.FixedVersion
      "Severity" $finding.Severity)) -}}
    {{- "\n" -}}
  {{- end -}}
{{- end -}}
