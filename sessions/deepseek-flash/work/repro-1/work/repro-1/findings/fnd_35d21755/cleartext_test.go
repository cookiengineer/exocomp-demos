// Reproduction for fnd_35d21755 - credentials and form submissions accepted
// over cleartext HTTP with no TLS listener (CWE-319).
//
// Proof steps:
//
//	1) a TLS handshake against 127.0.0.1:18080 fails  -> no HTTPS listener
//	2) GET / over plaintext serves a login form with a password field
//	3) exactly ONE non-persistent auth check: POST /login with EMPTY
//	   credentials over plaintext answers "Invalid credentials." and issues no
//	   cookie -> the login handler is reachable and processed in the clear
//	4) no Strict-Transport-Security header on any response and no redirect
//	   from http to https
//
// RoE compliance: no credentials are guessed or supplied, no data is written
// (POST /comment is never called), nothing is persisted. The single POST
// /login with empty fields is the "non-persistent auth check" the RoE allows.
//
// Limitation recorded: the listener is bound to 127.0.0.1, so an on-path
// attacker must already be positioned on the host; the impact is therefore
// conditional on the service being exposed beyond loopback.
//
// Run:
//
//	REPRO_TARGET_URL=http://127.0.0.1:18080 go test -v -count=1 ./findings/fnd_35d21755/...
package cleartext

import (
	"crypto/tls"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	"exocomp-repro/internal/repro"
)

func TestCleartextHTTPNoTLSListener(t *testing.T) {
	base := repro.TargetURL(t)
	repro.RequireReachable(t, base)

	u, err := url.Parse(base)
	if err != nil {
		t.Fatalf("bad target URL %q: %v", base, err)
	}
	host := u.Host
	hostname, _, _ := net.SplitHostPort(host)

	// --- 1) TLS handshake must fail ------------------------------------
	// InsecureSkipVerify is set on purpose: we are probing whether the port
	// speaks TLS at all, not whether its certificate is trusted.
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, tlsErr := tls.DialWithDialer(dialer, "tcp", host, &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // intentional: probing for any TLS listener
		ServerName:         hostname,
		MinVersion:         tls.VersionTLS12,
	})
	tlsOK := tlsErr == nil
	if tlsOK {
		defer conn.Close()
		t.Logf("TLS handshake SUCCEEDED with %s (cipher %s) - finding would be refuted", conn.RemoteAddr(), tls.CipherSuiteName(conn.ConnectionState().CipherSuite))
	} else {
		t.Logf("TLS handshake FAILED as expected: %v", tlsErr)
	}

	// --- 2) index page over cleartext ----------------------------------
	root := repro.Get(t, base+"/")
	repro.Log(t, "2) plaintext GET /", root)

	// --- 3) single non-persistent auth check over cleartext ------------
	login := repro.PostForm(t, base+"/login", url.Values{"username": {""}, "password": {""}})
	repro.Log(t, "3) plaintext POST /login (empty credentials, non-persistent)", login)

	// --- Evidence artefact ---------------------------------------------
	var ev strings.Builder
	ev.WriteString("fnd_35d21755 - cleartext HTTP, no TLS listener\n")
	ev.WriteString("target: " + base + "\n")
	ev.WriteString("note: exactly one POST /login with EMPTY credentials (non-persistent auth check). No credential guessing, no data writes.\n\n")
	if tlsOK {
		ev.WriteString("=== 1) TLS handshake: SUCCEEDED (no finding) ===\n")
	} else {
		ev.WriteString("=== 1) TLS handshake to " + host + " ===\n")
		ev.WriteString("tls.DialWithDialer(InsecureSkipVerify=true, min TLS1.2) -> ERROR: " + tlsErr.Error() + "\n")
		ev.WriteString("=> the listener does not speak TLS; it is a plaintext HTTP socket.\n\n")
	}
	ev.WriteString("=== 2) plaintext GET / (login form served over http) ===\n" + root.Dump() + "\n")
	ev.WriteString("=== 3) plaintext POST /login with empty credentials ===\n" + login.Dump() + "\n")
	repro.SaveEvidence(t, "fnd_35d21755_cleartext_no_tls.txt", ev.String())

	// --- Assertions ----------------------------------------------------
	if tlsOK {
		t.Errorf("a TLS listener answered on %s - fnd_35d21755 is REFUTED", host)
	}

	if !strings.Contains(root.Body, `action="/login"`) || !strings.Contains(root.Body, `type="password"`) {
		t.Errorf("index page does not contain the cleartext password login form")
	}

	noCookie := len(login.Header.Values("Set-Cookie")) == 0
	noHSTS := root.Header.Get("Strict-Transport-Security") == "" && login.Header.Get("Strict-Transport-Security") == ""

	if login.Header.Get("Location") != "" {
		t.Errorf("POST /login redirected to %q - unexpected for this target", login.Header.Get("Location"))
	}
	if !noHSTS {
		t.Errorf("Strict-Transport-Security present - finding partially refuted")
	}
	if !noCookie {
		t.Errorf("POST /login issued a cookie: %v", login.Header.Values("Set-Cookie"))
	}

	if t.Failed() {
		t.Fatalf("fnd_35d21755 NOT reproduced")
	}
	t.Logf("fnd_35d21755 REPRODUCED: no TLS listener (%v); login form and POST /login handled over cleartext; no HSTS, no Set-Cookie", tlsErr)
}

