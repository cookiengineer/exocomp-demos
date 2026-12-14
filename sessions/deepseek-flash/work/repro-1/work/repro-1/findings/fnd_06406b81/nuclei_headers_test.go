// Reproduction for fnd_06406b81 - nuclei template "http-missing-security-headers"
// (matcher: strict-transport-security), severity info, CVSS 0.0.
//
// What the scanner actually reported is reproducible: the response carries no
// Strict-Transport-Security header (nor any other baseline security header).
//
// Verdict rationale (see the counterevidence recorded on the finding):
//   - The matcher "strict-transport-security" is INAPPLICABLE here: the
//     service has no TLS listener at all (see fnd_35d21755 / the TLS handshake
//     failure reproduced in ./findings/fnd_35d21755), and HSTS is only
//     meaningful on HTTPS responses.
//   - The substantive header gaps (X-Content-Type-Options, CSP, X-Frame-Options,
//     Referrer-Policy, Permissions-Policy) are already covered - and verified -
//     by fnd_cc5b1b7c. This entry is a raw scanner template match with no
//     additional information and no standalone vulnerability.
//   => classified false_positive as a *vulnerability finding* (scanner info
//      duplicate of fnd_cc5b1b7c), not as a denial of the observed facts.
//
// Non-destructive: read-only GETs.
//
// Run:
//
//	REPRO_TARGET_URL=http://127.0.0.1:18080 go test -v -count=1 ./findings/fnd_06406b81/...
package nucleiheaders

import (
	"sort"
	"strings"
	"testing"

	"exocomp-repro/internal/repro"
)

func TestNucleiMissingSecurityHeadersMatch(t *testing.T) {
	base := repro.TargetURL(t)
	repro.RequireReachable(t, base)

	root := repro.Get(t, base+"/")
	repro.Log(t, "GET / (nuclei request reproduced)", root)

	present := make([]string, 0, len(root.Header))
	for k := range root.Header {
		present = append(present, k)
	}
	sort.Strings(present)

	var ev strings.Builder
	ev.WriteString("fnd_06406b81 - nuclei http-missing-security-headers (matcher: strict-transport-security)\n")
	ev.WriteString("target: " + base + "\n\n")
	ev.WriteString("=== GET / ===\n" + root.Dump() + "\n")
	ev.WriteString("=== analysis ===\n")
	ev.WriteString("headers present: " + strings.Join(present, ", ") + "\n")
	ev.WriteString("Strict-Transport-Security present: " + boolStr(root.Header.Get("Strict-Transport-Security") != "") + "\n")
	ev.WriteString("observation reproduced: HSTS header absent.\n")
	ev.WriteString("counterevidence: no TLS listener exists on this port, so HSTS is inapplicable;\n")
	ev.WriteString("counterevidence: the substantive header gaps are covered and verified by fnd_cc5b1b7c;\n")
	ev.WriteString("conclusion: scanner info-level template match, duplicate, not a standalone vulnerability (false_positive).\n")
	repro.SaveEvidence(t, "fnd_06406b81_nuclei_missing_headers.txt", ev.String())

	// The scanner's observation must hold for the record to be accurate.
	if root.Header.Get("Strict-Transport-Security") != "" {
		t.Errorf("Strict-Transport-Security IS present on GET / - the nuclei match no longer reproduces")
	}
	t.Logf("nuclei matcher reproduced: HSTS absent. headers present = %v", present)
	t.Logf("VERDICT: false_positive as a vulnerability finding - HSTS is inapplicable without TLS and the header gaps are already verified under fnd_cc5b1b7c")
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

