package poc

import (
	"net/url"
	"testing"
)

// TestNegativeCommandInjectionPing probes the /ping?host surface with benign,
// non-destructive payloads. It does not assert a vulnerability; it records the
// responses so the reproducer can judge whether the input is a verbatim echo or
// actually reaches a command interpreter.
func TestNegativeCommandInjectionPing(t *testing.T) {
	cases := []struct {
		name string
		host string
	}{
		{"loopback", "127.0.0.1"},
		{"semicolon_id", "127.0.0.1; id"},
		{"subshell_id", "$(id)"},
	}
	for _, c := range cases {
		resp := getRaw(t, "/ping", url.Values{"host": {c.host}}.Encode())
		writeEvidence(t, "cmdi_"+c.name+".txt", resp)
		t.Logf("cmdi %s status=%d body=%q", c.name, resp.Status, resp.Body)
	}
}

// TestNegativeReflectedXSS probes /search?q and /ping?host for unencoded
// reflection of an HTML/JS payload. It records the responses for later
// judgment; no assertion of vulnerability is made here.
func TestNegativeReflectedXSS(t *testing.T) {
	payload := "<script>alert(1)</script>"
	s := getRaw(t, "/search", url.Values{"q": {payload}}.Encode())
	writeEvidence(t, "reflected_xss_search.txt", s)
	t.Logf("search reflection status=%d body=%q", s.Status, s.Body)

	p := getRaw(t, "/ping", url.Values{"host": {payload}}.Encode())
	writeEvidence(t, "reflected_xss_ping.txt", p)
	t.Logf("ping reflection status=%d body=%q", p.Status, p.Body)
}

// TestStoredXSSNoPost documents the decision not to mutate shared demo state.
// Stored XSS via /comment is left as an unverified hypothesis (see facts).
func TestStoredXSSNoPost(t *testing.T) {
	t.Log("Stored XSS via /comment was NOT posted: posting would mutate shared demo state. Recorded as an unverified hypothesis.")
}
