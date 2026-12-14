// Reproduction for fnd_cc5b1b7c - no security response headers on any endpoint
// of the web application (CWE-693 / OWASP A05:2021).
//
// Proof: fetch every documented endpoint (plus a 404) and assert that the
// response header set contains none of
//
//	X-Content-Type-Options, X-Frame-Options, Content-Security-Policy,
//	Referrer-Policy, Permissions-Policy, Strict-Transport-Security
//
// and that an Origin-bearing request returns no Access-Control-Allow-Origin.
//
// Non-destructive: read-only GETs only.
//
// Run:
//
//	REPRO_TARGET_URL=http://127.0.0.1:18080 go test -v -count=1 ./findings/fnd_cc5b1b7c/...
package secheaders

import (
	"sort"
	"strings"
	"testing"

	"exocomp-repro/internal/repro"
)

var required = []string{
	"X-Content-Type-Options",
	"X-Frame-Options",
	"Content-Security-Policy",
	"Referrer-Policy",
	"Permissions-Policy",
	"Strict-Transport-Security",
}

func TestMissingSecurityResponseHeaders(t *testing.T) {
	base := repro.TargetURL(t)
	repro.RequireReachable(t, base)

	endpoints := []string{
		"/",
		"/healthz",
		"/search?q=Welcome",
		"/download?file=welcome.txt",
		"/ping?host=127.0.0.1",
		"/robots.txt", // 404 path
	}

	type sample struct {
		path string
		ex   *repro.Exchange
	}
	var samples []sample
	for _, p := range endpoints {
		ex := repro.Get(t, base+p)
		repro.Log(t, "GET "+p, ex)
		samples = append(samples, sample{p, ex})
	}

	// Origin-bearing request over a raw socket, so the Origin header is
	// delivered exactly as a cross-site browser request would send it.
	host := repro.HostOf(base)
	rawReq := "GET / HTTP/1.1\r\nHost: " + host + "\r\nOrigin: http://example.invalid\r\nConnection: close\r\n\r\n"
	rawResp := repro.Raw(t, host, rawReq)
	t.Logf("--- raw Origin-bearing request ---\n%s", rawResp)

	// --- Evidence artefact ---------------------------------------------
	var ev strings.Builder
	ev.WriteString("fnd_cc5b1b7c - missing security response headers\n")
	ev.WriteString("target: " + base + "\n")
	ev.WriteString("note: read-only GETs. Expected baseline headers: " + strings.Join(required, ", ") + "\n\n")
	for _, s := range samples {
		ev.WriteString("=== GET " + s.path + " ===\n" + s.ex.Dump() + "\n")
	}
	ev.WriteString("=== raw request with Origin header ===\n" + rawResp + "\n")
	repro.SaveEvidence(t, "fnd_cc5b1b7c_missing_security_headers.txt", ev.String())

	// --- Assertions ----------------------------------------------------
	missingOnAll := map[string]bool{}
	for _, h := range required {
		missingOnAll[h] = true
	}
	for _, s := range samples {
		for _, h := range required {
			if v := s.ex.Header.Get(h); v != "" {
				missingOnAll[h] = false
				t.Logf("header %s PRESENT on %s: %q", h, s.path, v)
			}
		}
		present := make([]string, 0, len(s.ex.Header))
		for k := range s.ex.Header {
			present = append(present, k)
		}
		sort.Strings(present)
		t.Logf("GET %-32s -> %s  headers=%v", s.path, s.ex.Status, present)
	}
	for _, h := range required {
		if !missingOnAll[h] {
			t.Errorf("header %s was present on at least one endpoint - finding is not universal", h)
		}
	}

	if strings.Contains(strings.ToLower(rawResp), "access-control-allow-origin") {
		t.Errorf("Access-Control-Allow-Origin returned for an Origin-bearing request - finding partially refuted")
	}

	if t.Failed() {
		t.Fatalf("fnd_cc5b1b7c NOT reproduced")
	}
	t.Logf("fnd_cc5b1b7c REPRODUCED: none of %v is present on any of the %d endpoints; no ACAO header",
		required, len(samples))
}

