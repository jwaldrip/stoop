package httpapi

import (
	"bytes"
	"encoding/json"
	"html/template"

	"github.com/jwaldrip/stoop/collector/internal/totals"
)

var repoReport = template.Must(template.New("report").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>Stoop CI report</title></head>
<body><main><h1>Stoop CI report</h1>
<p>Reported CI activity from {{.From}} through {{.To}}, inclusive (UTC).</p>
{{if eq .Jobs 0}}<p>No CI jobs reported in this period.</p>{{end}}
<dl>
<dt>Jobs</dt><dd>{{.Jobs}} jobs reported.</dd>
<dt>Jobs with skips</dt><dd>{{.JobsSkipping}} jobs skipped at least one check.</dd>
<dt>Checks</dt><dd>{{.Checks}} checks considered.</dd>
<dt>Skipped checks</dt><dd>{{.Skipped}} checks reused a prior result instead of running again.</dd>
<dt>Time saved</dt><dd>{{.SavedMS}} ms of estimated execution avoided by skips.</dd>
<dt>Overhead</dt><dd>{{.OverheadMS}} ms spent checking inputs and managing reuse.</dd>
<dt>Net time saved</dt><dd>{{.NetSavedMS}} ms, saved time minus overhead. This can be negative before enough checks are skipped.</dd>
<dt>Largest saving</dt><dd>{{.LargestSavedMS}} ms, the largest reported saving for one check.</dd>
<dt>Longest unchanged</dt><dd>{{.LongestUnchangedS}} seconds, the longest reported unchanged period.</dd>
</dl>
<p>Read about <a href="https://stoop.build/docs/privacy.html#reports">what reports contain</a> and <a href="https://stoop.build/docs/privacy.html#totals">how totals are counted</a>.</p>
</main></body></html>`))

func renderReport(data []byte) ([]byte, error) {
	var response struct {
		Last30 totals.Window `json:"last_30_days"`
	}
	if err := json.Unmarshal(data, &response); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := repoReport.Execute(&out, response.Last30); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
