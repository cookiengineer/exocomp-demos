// Reproduction for fnd_4596e0e1 - nuclei template "form-detection",
// severity info, CVSS 0.0, no CWE/OWASP mapping.
//
// The scanner observation is reproducible: the root document contains two HTML
// forms (POST /comment and POST /login).
//
// Verdict rationale: this is pure reconnaissance output. Finding HTML forms is
// not a vulnerability and the template asserts nothing about their safety.
// The security-relevant properties of those forms (missing anti-CSRF token,
// cleartext submission) are tracked separately in fnd_1a794aa0 and
// fnd_35d21755. => false_positive as a vulnerability finding.
//
// Non-destructive: single read-only GET /.
//
// Run:
//
//	REPRO_TARGET_URL=http://127.0.0.1:18080 go test -v -count=1 ./findings/fnd_4596e0e1/...
package formdetect

import (
	"regexp"
	"strings"
	"testing"

	"exocomp-repro/internal/repro"
)

var formTagRE = regexp.MustCompile(`(?i)<form[^>]*>`)

func TestNucleiFormDetectionMatch(t *testing.T) {
	base := repro.TargetURL(t)
	repro.RequireReachable(t, base)

	root := repro.Get(t, base+"/")
	repro.Log(t, "GET / (nuclei request reproduced)", root)

	tags := formTagRE.FindAllString(root.Body, -1)

	var ev strings.Builder
	ev.WriteString("fnd_4596e0e1 - nuclei form-detection\n")
	ev.WriteString("target: " + base + "\n\n")
	ev.WriteString("=== GET / ===\n" + root.Dump() + "\n")
	ev.WriteString("=== analysis ===\n")
	ev.WriteString("form tags found: " + itoa(len(tags)) + "\n")
	for _, tg := range tags {
		ev.WriteString("  " + tg + "\n")
	}
	ev.WriteString("conclusion: pure recon observation - presence of HTML forms is not a vulnerability (false_positive as a vulnerability finding).\n")
	repro.SaveEvidence(t, "fnd_4596e0e1_nuclei_form_detection.txt", ev.String())

	if len(tags) == 0 {
		t.Errorf("no <form> tag found on GET / - the nuclei match no longer reproduces")
	}
	t.Logf("nuclei matcher reproduced: %d form tag(s) found: %v", len(tags), tags)
	t.Logf("VERDICT: false_positive as a vulnerability finding - form detection is reconnaissance only; the security-relevant form issues are tracked in fnd_1a794aa0 and fnd_35d21755")
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

