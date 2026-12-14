package poc

import (
	"strings"
	"testing"
)

// TestMissingSecurityHeaders reproduces fnd_525dd0c8 by enumerating which
// security headers are absent from the root document.
func TestMissingSecurityHeaders(t *testing.T) {
	c := getRaw(t, "/", "")
	writeEvidence(t, "security_headers_root.txt", c)

	required := []string{
		"Content-Security-Policy",
		"X-Frame-Options",
		"X-Content-Type-Options",
		"Strict-Transport-Security",
		"Referrer-Policy",
		"Permissions-Policy",
	}
	var missing []string
	for _, h := range required {
		if c.Header.Get(h) == "" {
			missing = append(missing, h)
		}
	}
	t.Logf("present headers: %v", c.Header)
	t.Logf("missing security headers: %v", missing)

	if len(missing) == 0 {
		t.Fatalf("expected missing security headers but all were present")
	}
	if !containsSlice(missing, "Permissions-Policy") {
		t.Fatalf("Permissions-Policy unexpectedly present; missing=%v", missing)
	}
}

func containsSlice(hay []string, needle string) bool {
	for _, h := range hay {
		if strings.EqualFold(h, needle) {
			return true
		}
	}
	return false
}
