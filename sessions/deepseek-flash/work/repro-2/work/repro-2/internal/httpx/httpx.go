// Package httpx provides minimal, deterministic helpers for the round-2
// reproduction tests (fnd_b72f64c8, fnd_5bc79984, fnd_73041ca3 and the
// objective DEMO_FLAG capture). It uses only the Go standard library.
package httpx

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

// TargetURL returns the base URL of the in-scope target. It is read from the
// REPRO_TARGET_URL environment variable and defaults to the scoped asset
// http://127.0.0.1:18080. No other host/port is ever contacted.
func TargetURL() string {
	if v := os.Getenv("REPRO_TARGET_URL"); v != "" {
		return strings.TrimRight(v, "/")
	}
	return "http://127.0.0.1:18080"
}

// ModuleRoot resolves the module directory (./work/repro-2) relative to this
// source file, so evidence paths do not depend on the test working directory.
func ModuleRoot() string {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "."
	}
	// file = .../work/repro-2/internal/httpx/httpx.go
	// dir  = .../work/repro-2/internal/httpx
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

// EvidenceDir returns the directory where captured HTTP exchanges are written.
// It honours REPRO_EVIDENCE_DIR and otherwise defaults to <module>/evidence.
func EvidenceDir() string {
	if v := os.Getenv("REPRO_EVIDENCE_DIR"); v != "" {
		return v
	}
	return filepath.Join(ModuleRoot(), "evidence")
}

// Response is a fully read HTTP response (body buffered for assertion + evidence).
type Response struct {
	StatusLine string
	StatusCode int
	Header     http.Header
	Body       []byte
}

// NewClient returns a client with a bounded timeout (no unbounded hangs).
func NewClient() *http.Client {
	return &http.Client{Timeout: 10 * time.Second}
}

// Do sends a single HTTP request. When form is non-nil the request is a
// urlencoded POST; otherwise a body-less request is sent. Exactly one request
// is issued per call.
func Do(client *http.Client, method, rawurl string, form url.Values) (*Response, error) {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, rawurl, body)
	if err != nil {
		return nil, err
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	return &Response{
		StatusLine: resp.Status,
		StatusCode: resp.StatusCode,
		Header:     resp.Header.Clone(),
		Body:       payload,
	}, nil
}

// RequireReachable verifies the target answers /healthz and skips the test
// (rather than failing unpredictably) when the target is unavailable.
func RequireReachable(t *testing.T, client *http.Client, target string) {
	t.Helper()
	resp, err := Do(client, http.MethodGet, target+"/healthz", nil)
	if err != nil {
		t.Skipf("target %s not reachable, skipping: %v", target, err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Skipf("target %s /healthz returned %d, skipping", target, resp.StatusCode)
	}
}

// Recorder accumulates captured request/response evidence as plain text.
type Recorder struct {
	b strings.Builder
}

// Add records a labelled request/response exchange.
func (r *Recorder) Add(title, request string, resp *Response) {
	fmt.Fprintf(&r.b, "=== %s ===\n", title)
	fmt.Fprintf(&r.b, "REQUEST: %s\n", request)
	fmt.Fprintf(&r.b, "STATUS: %s\n", resp.StatusLine)
	fmt.Fprintf(&r.b, "CONTENT-TYPE: %s\n", resp.Header.Get("Content-Type"))
	fmt.Fprintf(&r.b, "CONTENT-LENGTH: %s\n", resp.Header.Get("Content-Length"))
	fmt.Fprintf(&r.b, "BODY (%d bytes):\n%s\n\n", len(resp.Body), string(resp.Body))
}

// AddNote records a free-form note in the evidence stream.
func (r *Recorder) AddNote(note string) {
	fmt.Fprintf(&r.b, "NOTE: %s\n\n", note)
}

// String returns the accumulated evidence text.
func (r *Recorder) String() string { return r.b.String() }

// Write persists the accumulated evidence into EvidenceDir()/filename.
func (r *Recorder) Write(filename string) (string, error) {
	dir := EvidenceDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	path := filepath.Join(dir, filename)
	if err := os.WriteFile(path, []byte(r.b.String()), 0o644); err != nil {
		return "", err
	}
	return path, nil
}

// WriteOnCleanup registers evidence persistence so partial captures are kept
// even if an assertion fails midway.
func (r *Recorder) WriteOnCleanup(t *testing.T, filename string) {
	t.Helper()
	t.Cleanup(func() {
		path, err := r.Write(filename)
		if err != nil {
			t.Errorf("write evidence %s: %v", filename, err)
			return
		}
		t.Logf("evidence written to %s", path)
	})
}
