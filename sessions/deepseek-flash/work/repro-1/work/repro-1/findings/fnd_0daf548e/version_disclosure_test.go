// Reproduction for fnd_0daf548e - server banner and stdlib error pages
// disclose the exact Python interpreter version (CWE-200).
//
// Proof:
//
//	1) the `Server` header of every endpoint contains the application name and
//	   the exact interpreter build ("exocomp-demo-webapp/1.0 Python/3.12.13")
//	2) HEAD / is rejected by the stdlib error handler ("501 Unsupported
//	   method ('HEAD')"), which identifies http.server.BaseHTTPRequestHandler
//	3) a malformed request line returns the stdlib HTML error page, echoing
//	   the raw request token back to the client
//
// Non-destructive: read-only GETs plus one hand-written raw request.
//
// Run:
//
//	REPRO_TARGET_URL=http://127.0.0.1:18080 go test -v -count=1 ./findings/fnd_0daf548e/...
package versiondisc

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"exocomp-repro/internal/repro"
)

var pyVersionRE = regexp.MustCompile(`Python/(\d+\.\d+\.\d+)`)

func TestPythonVersionDisclosure(t *testing.T) {
	base := repro.TargetURL(t)
	repro.RequireReachable(t, base)

	endpoints := []string{"/", "/healthz", "/search?q=Welcome", "/download?file=welcome.txt", "/ping?host=127.0.0.1", "/robots.txt"}

	var samples []*repro.Exchange
	for _, p := range endpoints {
		ex := repro.Get(t, base+p)
		repro.Log(t, "GET "+p, ex)
		samples = append(samples, ex)
	}

	// 2) HEAD is not implemented -> stdlib 501 page. Go surfaces the reason
	//    phrase sent by the server in the status line.
	req, err := http.NewRequest(http.MethodHead, base+"/", nil)
	if err != nil {
		t.Fatalf("build HEAD: %v", err)
	}
	headStatus := ""
	if resp, err := repro.Client().Do(req); err == nil {
		headStatus = resp.Status
		resp.Body.Close()
	} else {
		t.Logf("HEAD / transport error: %v", err)
	}
	t.Logf("HEAD / -> %s", headStatus)

	// 3) malformed request line -> stdlib HTML error page.
	host := repro.HostOf(base)
	malformed := "GARBAGE-REQUEST-LINE exocomp\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"
	rawResp := repro.Raw(t, host, malformed)
	t.Logf("--- malformed request ---\n%s", rawResp)

	// --- Evidence artefact ---------------------------------------------
	var ev strings.Builder
	ev.WriteString("fnd_0daf548e - Python interpreter version disclosure\n")
	ev.WriteString("target: " + base + "\n")
	ev.WriteString("note: read-only GETs, one HEAD, one malformed raw request.\n\n")
	for i, ex := range samples {
		ev.WriteString("=== GET " + endpoints[i] + " ===\n" + ex.Dump() + "\n")
	}
	ev.WriteString("=== HEAD / ===\nStatus line: " + headStatus + "\n\n")
	ev.WriteString("=== malformed request line ===\n> " + strings.ReplaceAll(malformed, "\r\n", "\n> ") + "\n" + rawResp + "\n")
	repro.SaveEvidence(t, "fnd_0daf548e_python_version_disclosure.txt", ev.String())

	// --- Assertions ----------------------------------------------------
	var disclosed string
	for i, ex := range samples {
		srv := ex.Header.Get("Server")
		if srv == "" {
			t.Errorf("GET %s has no Server header", endpoints[i])
			continue
		}
		m := pyVersionRE.FindStringSubmatch(srv)
		if m == nil {
			t.Errorf("GET %s Server header %q does not disclose a Python version", endpoints[i], srv)
			continue
		}
		disclosed = m[1]
	}
	if disclosed == "" {
		t.Fatalf("no Python version disclosed in any Server header - fnd_0daf548e NOT reproduced")
	}

	if !strings.Contains(headStatus, "Unsupported method") {
		t.Errorf("HEAD / status %q is not the stdlib 'Unsupported method' error", headStatus)
	}
	if !strings.Contains(rawResp, "Error response") || !strings.Contains(rawResp, "<html") {
		t.Errorf("malformed request did not return the stdlib HTML error page: %q", rawResp)
	}
	if !strings.Contains(rawResp, "GARBAGE-REQUEST-LINE") {
		t.Errorf("stdlib error page did not echo the raw request token")
	}

	if t.Failed() {
		t.Fatalf("fnd_0daf548e NOT reproduced")
	}
	t.Logf("fnd_0daf548e REPRODUCED: Server header discloses Python/%s on all %d endpoints; stdlib 501/400 error pages confirmed", disclosed, len(samples))
}

