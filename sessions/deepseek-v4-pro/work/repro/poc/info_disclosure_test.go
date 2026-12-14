package poc

import (
	"strings"
	"testing"
)

// TestPathDisclosure reproduces fnd_f5ce7d86 (absolute path /app/files
// disclosed via a /download error message).
func TestPathDisclosure(t *testing.T) {
	c := getRaw(t, "/download", "file=nonexistent.txt")
	writeEvidence(t, "path_disclosure.txt", c)
	if c.Status != 404 {
		t.Fatalf("status = %d, want 404", c.Status)
	}
	if !strings.Contains(c.Body, "/app/files") {
		t.Fatalf("body missing /app/files disclosure: %q", c.Body)
	}
	t.Logf("Path disclosure confirmed: %q", c.Body)
}
