package fnd_73041ca3

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"exocomp-repro-2/internal/httpx"
)

// TestDownloadErrorPathDisclosure reproduces fnd_73041ca3.
//
// Source basis (/app/server.py, handle_download): on OSError the handler returns
//
//	Cannot read {name}: {error}
//
// where {error} is the raw Python OSError including the fully resolved path
// (path = os.path.join(FILES_DIR, name) with FILES_DIR = /app/files). A plain
// GET for a non-existent file therefore leaks the absolute deployment root.
func TestDownloadErrorPathDisclosure(t *testing.T) {
	target := httpx.TargetURL()
	client := httpx.NewClient()
	httpx.RequireReachable(t, client, target)

	rec := &httpx.Recorder{}
	rec.WriteOnCleanup(t, "fnd_73041ca3_download_error_disclosure.txt")

	probe := "../../nonexistent-probe-xyz.txt"
	rawurl := target + "/download?file=" + url.QueryEscape(probe)

	resp, err := httpx.Do(client, http.MethodGet, rawurl, nil)
	if err != nil {
		t.Fatalf("GET /download failed: %v", err)
	}
	rec.Add("GET /download with traversal-style nonexistent probe (read-only)", "GET /download?file="+url.QueryEscape(probe), resp)

	body := string(resp.Body)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("want HTTP 404, got %d (body %q)", resp.StatusCode, body)
	}
	if !strings.Contains(body, "/app/files/") {
		t.Fatalf("expected body to leak absolute path '/app/files/', got %q", body)
	}
	if !strings.Contains(body, "nonexistent-probe-xyz.txt") {
		t.Fatalf("expected body to reference the requested name, got %q", body)
	}

	rec.AddNote("Disclosed absolute path segment: '/app/files/' (reveals BASE_DIR=/app and FILES_DIR=/app/files). Endpoint unauthenticated; read-only GET.")
}
