// Reproduction for fnd_acd439fc - nuclei template "tech-detect"
// (matcher: python), severity info, CVSS 0.0, no CWE/OWASP mapping.
//
// The scanner observation is reproducible: the Server response header
// contains "Python/<version>", so a Python technology match is correct.
//
// Verdict rationale: technology fingerprinting is reconnaissance, not a
// vulnerability. The one genuinely security-relevant consequence - that the
// exact interpreter patch version is disclosed - is tracked (and verified)
// separately in fnd_0daf548e. No CVE can be mapped to this custom build
// (facts fct_2e5c5695 / fct_9430186a). => false_positive as a vulnerability
// finding.
//
// Non-destructive: read-only GETs.
//
// Run:
//
//	REPRO_TARGET_URL=http://127.0.0.1:18080 go test -v -count=1 ./findings/fnd_acd439fc/...
package techdetect

import (
	"regexp"
	"strings"
	"testing"

	"exocomp-repro/internal/repro"
)

var pythonRE = regexp.MustCompile(`(?i)python`)

func TestNucleiTechDetectPythonMatch(t *testing.T) {
	base := repro.TargetURL(t)
	repro.RequireReachable(t, base)

	root := repro.Get(t, base+"/")
	repro.Log(t, "GET / (nuclei request reproduced)", root)

	srv := root.Header.Get("Server")

	var ev strings.Builder
	ev.WriteString("fnd_acd439fc - nuclei tech-detect (matcher: python)\n")
	ev.WriteString("target: " + base + "\n\n")
	ev.WriteString("=== GET / ===\n" + root.Dump() + "\n")
	ev.WriteString("=== analysis ===\n")
	ev.WriteString("Server header: " + srv + "\n")
	ev.WriteString("python matcher matches Server header: " + boolStr(pythonRE.MatchString(srv)) + "\n")
	ev.WriteString("conclusion: technology fingerprint from a response header - reconnaissance only, not a vulnerability (false_positive as a vulnerability finding).\n")
	repro.SaveEvidence(t, "fnd_acd439fc_nuclei_tech_detect.txt", ev.String())

	if !pythonRE.MatchString(srv) {
		t.Errorf("Server header %q does not contain 'Python' - the nuclei tech-detect match no longer reproduces", srv)
	}
	t.Logf("nuclei matcher reproduced: Server header = %q", srv)
	t.Logf("VERDICT: false_positive as a vulnerability finding - tech detection is reconnaissance; the version-disclosure aspect is verified under fnd_0daf548e")
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

