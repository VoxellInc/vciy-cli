# @vciy/cli (`github.com/VoxellInc/vciy-cli`)

[![Go Reference](https://pkg.go.dev/badge/github.com/VoxellInc/vciy-cli.svg)](https://pkg.go.dev/github.com/VoxellInc/vciy-cli)
[![OpenVEX Verified](https://app.vciy.com/badge/openvex.svg)](https://vciy.com/verify)
[![Live CISA KEV](https://app.vciy.com/badge/kev.svg)](https://vciy.com/kev)
[![AI Docs Truth](https://api.voxell.ai/badge/github.com/voxellinc/vciy-cli.svg)](https://voxell.ai/audit/)

Zero-dependency Node CLI (`npx`) and Go client module (`github.com/VoxellInc/vciy-cli`) that check a repository's lockfiles and VEX documents against published affected version ranges on **[vciy.com](https://vciy.com)** ([app.vciy.com](https://app.vciy.com/)), gate active [CISA KEV](https://vciy.com/kev) obligations, and send two gauges to your own OpenTelemetry collector.

```sh
npx -y github:VoxellInc/vciy-cli scan --otel
```

No key is needed. It prints three counts, a link to the rows behind them and a link to claim the
repository:

```
vciy · 9 findings checked against records as of 2026-12-12
  5  outside the published affected range
  0  could not be placed against a range
  4  inside the affected range (1 on CISA's KEV list)
full rows: https://app.vciy.com/ci/run/r_...
claim this repository: https://app.vciy.com/ci/claim/... (works until 2026-12-19)
checked in 0.41 s
```

vciy places each version in the published range. You make the call and sign it. A manifest such as
`requirements.txt` or `go.mod` never places a version outside a range: it does not say what was
installed.

## Go Client & CLI (`pkg.go.dev`)

```sh
go install github.com/VoxellInc/vciy-cli/cmd/vciy@v0.2.0
vciy -lockfile package-lock.json -vex security/openvex.json -fail-on-kev
```

```go
package main

import (
	"context"
	"fmt"
	"log"

	vciycli "github.com/VoxellInc/vciy-cli"
)

func main() {
	lf, err := vciycli.LoadSanitizedFile(".", "package-lock.json")
	if err != nil {
		log.Fatal(err)
	}
	cli := vciycli.NewClient("", "")
	resp, err := cli.Evaluate(context.Background(), vciycli.EvaluateRequest{
		Repo:  "acme/service",
		Files: []vciycli.FileInput{lf},
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Print(vciycli.FormatReport(*resp, true))
}
```

## The two metrics

Both are OTLP gauges, one point per run, with `vcs.repository.name` and `cicd.pipeline.name` on the
point and `cicd.pipeline.run.id` on the resource.

| name | what it counts |
|---|---|
| `vciy.cves.suppressed` | findings (CVE, package, version) in the lockfiles placed outside the published affected range |
| `vciy.premise.broken` | CVEs your VEX documents call not affected that are on CISA's Known Exploited list |

`vciy.premise.broken` is not sent when the list could not be read and there were statements to check.
Nothing is suppressed for you: the name counts the findings the published ranges rule out.

The collector is read from `--otel-endpoint`, `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT`,
`OTEL_EXPORTER_OTLP_ENDPOINT` or `http://localhost:4318`, with `OTEL_EXPORTER_OTLP_HEADERS`,
`OTEL_SERVICE_NAME` and `OTEL_RESOURCE_ATTRIBUTES`. The body is OTLP/HTTP JSON. For Datadog
without an Agent:

```sh
OTEL_EXPORTER_OTLP_METRICS_HEADERS="dd-api-key=$DD_API_KEY" \
  npx -y github:VoxellInc/vciy-cli scan --otel-endpoint https://otlp.datadoghq.com
```

## What leaves your machine

- To vciy: the lockfiles and VEX documents (credentials and tokens inside URLs are removed first),
  the repository name, and with `--otel` the workflow name, run id, branch and commit. The files
  are checked and not stored; the findings are.
- Files found on their own are never followed through a link. A file you name is not followed out of
  the directory, or to a file of another name, through a link.
- To your collector: the metrics. vciy never sees your endpoint or your headers.

## Options

```
--lockfile <path>   a lockfile or a directory to search (repeatable)
--vex <path>        a CycloneDX, OpenVEX or CSAF document (repeatable)
--repo <name>       repository name
--token <token>     a vciy CI token (or VCIY_TOKEN)
--fail-on-kev       exit 1 when something inside a range, or called not affected, is on CISA's KEV list
--output <file>     write the answer as JSON
--endpoint <url>    vciy (or VCIY_API_URL)
```

Exit status: 0 checked, 1 `--fail-on-kev` found something or could not read CISA's list, 2 the files
could not be checked, 3 vciy could not be reached. A collector that refuses the metrics is a warning,
never a failure.

## Dashboards

[Datadog JSON](https://app.vciy.com/assets/dashboards/vciy-datadog.json) (New Dashboard, Import) and
[Grafana JSON](https://app.vciy.com/assets/dashboards/vciy-grafana.json) (Dashboards, New, Import).

## Verification, VEX & Scanner Comparison Hubs

- **[Browser WebCrypto OpenVEX & SHA-256 Receipt Verifier](https://vciy.com/verify)** and **[Institutional Trust & Feed Provenance](https://vciy.com/trust)**
- **[Frontier LLM CVE, CISA KEV & OpenVEX Safety Leaderboard](https://vciy.com/leaderboard)** and **[Multi-Authority Scoreboard](https://vciy.com/scoreboard)**
- **[CycloneDX VEX & OpenVEX CISA KEV Gate](https://vciy.com/vex)** and **[Vulnerability Decision Records](https://vciy.com/vdr)**
- **[Trivy & Grype Scanner Noise vs Vesper Triage](https://vciy.com/compare/trivy-grype-scanner-noise-vs-vesper)**, **[Cisco KEV Patch Audit](https://vciy.com/compare/cisco-kev-patch-audit)** ([Cisco](https://vciy.com/vendor/cisco)), **[Fortinet KEV Patch Triage](https://vciy.com/compare/fortinet-kev-patch-triage)** ([Fortinet](https://vciy.com/vendor/fortinet)), and **[Microsoft Vendor Hub](https://vciy.com/vendor/microsoft)**
- **[CISA KEV This Week](https://vciy.com/kev/this-week)**, **[Authority Disagreements](https://vciy.com/disagreements)**, **[vciy MCP Server](https://vciy.com/mcp)**, and **[GitHub Action (`VoxellInc/vciy-action`)](https://github.com/VoxellInc/vciy-action)**

## License

MIT License. Copyright (c) 2026 Voxell, Inc.
