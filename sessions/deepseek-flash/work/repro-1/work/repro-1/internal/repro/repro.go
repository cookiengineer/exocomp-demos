// Package repro holds shared helpers for the exocomp-repro reproduction suite.
//
// Design rules (see findings fnd_1daed55f, fnd_269dca93, fnd_0240baab, ...):
//   - The target is read from the REPRO_TARGET_URL environment variable and
//     falls back to the documented in-scope default http://127.0.0.1:18080.
//   - If the target is unreachable the calling test is SKIPPED, never failed.
//   - Every exchange is rendered as a deterministic text dump and written to the
//     evidence directory (REPRO_EVIDENCE_DIR, default ../../evidence relative to
//     the test package directory) so the artefacts can be attached to findings.
//   - No credentials, no state-changing writes: GET only, plus a single
//     non-persistent empty-credential POST /login where a test needs it.
package repro

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// DefaultTargetURL is the only in-scope target of this engagement.
const DefaultTargetURL = "http://127.0.0.1:18080"

// TargetURL resolves the base URL of the target under test.
func TargetURL(t *testing.T) string {
	t.Helper()
	if v := strings.TrimSpace(os.Getenv("REPRO_TARGET_URL")); v != "" {
		return strings.TrimRight(v, "/")
	}
	t.Logf("REPRO_TARGET_URL not set; using documented in-scope default %s", DefaultTargetURL)
	return DefaultTargetURL
}

// RequireReachable skips the test when the target cannot be reached.
func RequireReachable(t *testing.T, base string) {
	t.Helper()
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		t.Fatalf("invalid target URL %q: %v", base, err)
	}
	c, err := net.DialTimeout("tcp", u.Host, 3*time.Second)
	if err != nil {
		t.Skipf("target %s is unreachable from this sandbox (%v); set REPRO_TARGET_URL to a reachable instance", base, err)
	}
	c.Close()
}

// Client returns the HTTP client used for every request. Timeouts keep the
// suite deterministic and non-destructive.
func Client() *http.Client {
	return &http.Client{Timeout: 20 * time.Second}
}

// Exchange is one captured HTTP request/response pair used as evidence.
type Exchange struct {
	Method     string
	URL        string
	StatusCode int
	Status     string
	Header     http.Header
	Body       string
}

// Dump renders the exchange as a stable text artefact.
func (e *Exchange) Dump() string {
	var b strings.Builder
	fmt.Fprintf(&b, "> %s %s HTTP/1.1\n", e.Method, e.URL)
	b.WriteString("> Host: <target>\n")
	b.WriteString("> User-Agent: Go-http-client/1.1\n")
	b.WriteString("\n")
	fmt.Fprintf(&b, "< %s\n", e.Status)
	keys := make([]string, 0, len(e.Header))
	for k := range e.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range e.Header.Values(k) {
			fmt.Fprintf(&b, "< %s: %s\n", k, v)
		}
	}
	fmt.Fprintf(&b, "< \n< [body: %d bytes]\n", len(e.Body))
	b.WriteString(e.Body)
	if !strings.HasSuffix(e.Body, "\n") {
		b.WriteString("\n")
	}
	return b.String()
}

// Get performs a plain GET and captures the exchange.
func Get(t *testing.T, rawURL string) *Exchange {
	t.Helper()
	return do(t, http.MethodGet, rawURL, nil)
}

// PostForm sends a url-encoded form POST. Only used for non-persistent
// authentication checks (/login) - never for /comment.
func PostForm(t *testing.T, rawURL string, form url.Values) *Exchange {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, rawURL, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("cannot build POST %s: %v", rawURL, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return doReq(t, req)
}

func do(t *testing.T, method, rawURL string, _ http.Header) *Exchange {
	t.Helper()
	req, err := http.NewRequest(method, rawURL, nil)
	if err != nil {
		t.Fatalf("cannot build %s %s: %v", method, rawURL, err)
	}
	return doReq(t, req)
}

func doReq(t *testing.T, req *http.Request) *Exchange {
	t.Helper()
	resp, err := Client().Do(req)
	if err != nil {
		t.Fatalf("request %s %s failed: %v", req.Method, req.URL, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading body of %s %s: %v", req.Method, req.URL, err)
	}
	return &Exchange{
		Method:     req.Method,
		URL:        req.URL.String(),
		StatusCode: resp.StatusCode,
		Status:     resp.Status,
		Header:     resp.Header.Clone(),
		Body:       string(body),
	}
}

// EvidenceDir resolves the directory evidence artefacts are written to.
func EvidenceDir() (string, error) {
	if v := strings.TrimSpace(os.Getenv("REPRO_EVIDENCE_DIR")); v != "" {
		return v, nil
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	// tests live in <repro root>/findings/<finding-id>/
	return filepath.Clean(filepath.Join(wd, "..", "..", "evidence")), nil
}

// SaveEvidence writes an evidence artefact and returns its absolute path.
func SaveEvidence(t *testing.T, name, content string) string {
	t.Helper()
	dir, err := EvidenceDir()
	if err != nil {
		t.Fatalf("cannot resolve evidence dir: %v", err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("cannot create evidence dir %s: %v", dir, err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatalf("cannot write evidence file %s: %v", p, err)
	}
	abs, _ := filepath.Abs(p)
	t.Logf("evidence artefact written: %s (%d bytes)", abs, len(content))
	return abs
}

// Log renders an exchange into the `go test -v` output.
func Log(t *testing.T, label string, e *Exchange) {
	t.Helper()
	t.Logf("--- %s ---\n%s", label, e.Dump())
}

