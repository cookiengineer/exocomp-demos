package poc

import (
	"strings"
	"testing"
)

// TestTechDetect reproduces fnd_94c3b0ae by confirming the Server header and
// the Python technology fingerprint.
func TestTechDetect(t *testing.T) {
	c := getRaw(t, "/", "")
	writeEvidence(t, "techdetect_root.txt", c)

	server := c.Header.Get("Server")
	t.Logf("Server header: %q", server)
	if server == "" {
		t.Fatalf("missing Server header")
	}
	if !strings.Contains(server, "Python") {
		t.Fatalf("Server header does not fingerprint Python: %q", server)
	}
	if !containsFold(c.Body, "Vulnerable Webapp") && !containsFold(c.Body, "Damn Vulnerable Webapp") {
		t.Logf("note: body did not contain the expected title (body prefix=%q)", prefix(c.Body, 120))
	}
	t.Logf("Technology fingerprint confirmed: %s", server)
}
