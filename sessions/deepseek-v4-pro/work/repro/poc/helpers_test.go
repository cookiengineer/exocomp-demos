package poc

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// target is configurable via the TARGET environment variable; it is not a secret.
func target() string {
	if v := os.Getenv("TARGET"); v != "" {
		return v
	}
	return "http://127.0.0.1:18080"
}

// moduleRoot walks up from this file until it finds go.mod so evidence paths
// are stable regardless of the directory the test binary is invoked from.
func moduleRoot() string {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "."
	}
	dir := filepath.Dir(file)
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return dir
		}
		dir = parent
	}
}

type captured struct {
	Method string
	URL    string
	Status int
	Header http.Header
	Body   string
}

// do performs an HTTP request and returns the captured response. A nil form
// means no body; otherwise the form is URL-encoded and sent with the
// application/x-www-form-urlencoded content type.
func do(t *testing.T, method, path string, form url.Values) captured {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, target()+path, body)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return captured{Method: method, URL: target() + path, Status: resp.StatusCode, Header: resp.Header, Body: string(b)}
}

// get performs a GET where query is an already-encoded raw query string
// (without the leading '?'). This keeps path-traversal slashes literal to
// exactly match the originally observed requests.
func getRaw(t *testing.T, path string, query string) captured {
	t.Helper()
	p := path
	if query != "" {
		p += "?" + query
	}
	return do(t, http.MethodGet, p, nil)
}

// writeEvidence stores a captured response into <root>/evidence/<slug> and
// returns the sandbox-relative path.
func writeEvidence(t *testing.T, slug string, c captured) string {
	t.Helper()
	dir := filepath.Join(moduleRoot(), "evidence")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir evidence: %v", err)
	}
	p := filepath.Join(dir, slug)
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s %s\n", c.Method, c.URL)
	fmt.Fprintf(&sb, "Status: %d\n", c.Status)
	for k, vs := range c.Header {
		for _, v := range vs {
			fmt.Fprintf(&sb, "%s: %s\n", k, v)
		}
	}
	sb.WriteString("\n")
	sb.WriteString(c.Body)
	if err := os.WriteFile(p, []byte(sb.String()), 0o644); err != nil {
		t.Fatalf("write evidence: %v", err)
	}
	return p
}

func containsFold(haystack, needle string) bool {
	return strings.Contains(strings.ToLower(haystack), strings.ToLower(needle))
}
