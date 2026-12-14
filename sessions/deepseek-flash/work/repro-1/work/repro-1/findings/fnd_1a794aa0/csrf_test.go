// Reproduction for fnd_1a794aa0 - state-changing POST forms (/comment,
// /login) carry no anti-CSRF token and the app issues no session cookie
// (CWE-352).
//
// What is verified here is the *absence of controls*, which is what the
// finding actually claims:
//
//	1) GET / contains two POST forms (/comment, /login) with NO hidden input
//	   and NO token/CSRF/nonce field.
//	2) No GET route issues a token: GET /comment and GET /login are 404, so
//	   there is no token-issuing GET step either.
//	3) No response ever sets a cookie (Set-Cookie absent), including the one
//	   non-persistent empty-credential POST /login.
//
// HONEST COUNTEREVIDENCE (recorded with the finding):
//   - The application is stateless: it never issues a cookie or any other
//     session credential, so the classic CSRF impact - forcing a victim's
//     browser to act with the victim's ambient authenticated state - cannot be
//     demonstrated. There is no ambient authority to abuse.
//   - No cross-site request was actually forged; this reproduction is a
//     markup/header-level observation only.
//   - Therefore this is a defence-in-depth / hygiene gap, not a demonstrated
//     exploit. Severity stays low; no severity change is claimed.
//
// RoE: GET only, plus one non-persistent empty-credential POST /login.
// POST /comment is NOT called (the human declined any data writes).
//
// Run:
//
//	REPRO_TARGET_URL=http://127.0.0.1:18080 go test -v -count=1 ./findings/fnd_1a794aa0/...
package csrf

import (
	"net/url"
	"regexp"
	"strings"
	"testing"

	"exocomp-repro/internal/repro"
)

var (
	formRE  = regexp.MustCompile(`(?s)<form([^>]*)>(.*?)</form>`)
	attrRE  = regexp.MustCompile(`action="([^"]*)"`)
	inputRE = regexp.MustCompile(`(?s)<(?:input|textarea)[^>]*>`)
	nameRE  = regexp.MustCompile(`name="([^"]*)"`)
	tokenRE = regexp.MustCompile(`(?i)(csrf|xsrf|token|nonce|authenticity|__requestverification)`)
	hidden  = regexp.MustCompile(`(?i)type\s*=\s*"hidden"`)
)

type form struct {
	action string
	raw    string
	names  []string
	tokens []string
	hidden bool
}

func parseForms(html string) []form {
	var out []form
	for _, m := range formRE.FindAllStringSubmatch(html, -1) {
		f := form{raw: m[0]}
		if a := attrRE.FindStringSubmatch(m[1]); len(a) == 2 {
			f.action = a[1]
		}
		for _, in := range inputRE.FindAllString(m[2], -1) {
			if n := nameRE.FindStringSubmatch(in); len(n) == 2 {
				f.names = append(f.names, n[1])
				if tokenRE.MatchString(n[1]) {
					f.tokens = append(f.tokens, n[1])
				}
			}
			if hidden.MatchString(in) {
				f.hidden = true
			}
		}
		out = append(out, f)
	}
	return out
}

func TestNoAntiCSRFTokenAndNoSessionCookie(t *testing.T) {
	base := repro.TargetURL(t)
	repro.RequireReachable(t, base)

	root := repro.Get(t, base+"/")
	repro.Log(t, "GET / (markup under inspection)", root)

	commentGet := repro.Get(t, base+"/comment")
	repro.Log(t, "GET /comment (token-issuing step?)", commentGet)

	loginGet := repro.Get(t, base+"/login")
	repro.Log(t, "GET /login (token-issuing step?)", loginGet)

	healthz := repro.Get(t, base+"/healthz")
	search := repro.Get(t, base+"/search?q=Welcome")

	// One non-persistent auth check, empty credentials only.
	loginPost := repro.PostForm(t, base+"/login", url.Values{"username": {""}, "password": {""}})
	repro.Log(t, "POST /login with EMPTY credentials (non-persistent auth check)", loginPost)

	forms := parseForms(root.Body)
	var report strings.Builder
	for i, f := range forms {
		report.WriteString("form " + itoa(i+1) + ": action=" + f.action +
			" fields=" + strings.Join(f.names, ",") +
			" token_fields=[" + strings.Join(f.tokens, ",") + "]" +
			" has_hidden_input=" + boolStr(f.hidden) + "\n")
	}
	t.Logf("parsed forms:\n%s", report.String())

	// --- Evidence artefact ---------------------------------------------
	var ev strings.Builder
	ev.WriteString("fnd_1a794aa0 - no anti-CSRF token and no session cookie\n")
	ev.WriteString("target: " + base + "\n")
	ev.WriteString("note: GET only, plus one non-persistent empty-credential POST /login. POST /comment was NOT called (RoE: no data writes).\n\n")
	ev.WriteString("=== parsed POST forms on GET / ===\n" + report.String() + "\n")
	ev.WriteString("=== GET / ===\n" + root.Dump() + "\n")
	ev.WriteString("=== GET /comment ===\n" + commentGet.Dump() + "\n")
	ev.WriteString("=== GET /login ===\n" + loginGet.Dump() + "\n")
	ev.WriteString("=== GET /healthz ===\n" + healthz.Dump() + "\n")
	ev.WriteString("=== GET /search?q=Welcome ===\n" + search.Dump() + "\n")
	ev.WriteString("=== POST /login (empty credentials) ===\n" + loginPost.Dump() + "\n")
	repro.SaveEvidence(t, "fnd_1a794aa0_csrf_token_and_session.txt", ev.String())

	// --- Assertions ----------------------------------------------------
	// 1) both POST forms present, neither carries a token or hidden field
	var comment, login *form
	for i := range forms {
		switch forms[i].action {
		case "/comment":
			comment = &forms[i]
		case "/login":
			login = &forms[i]
		}
	}
	if comment == nil {
		t.Errorf("no POST form with action /comment found on /")
	} else {
		if len(comment.tokens) != 0 || comment.hidden {
			t.Errorf("/comment form unexpectedly carries a token/hidden field: %+v", comment.names)
		}
		t.Logf("/comment form fields: %v (no token field, no hidden input)", comment.names)
	}
	if login == nil {
		t.Errorf("no POST form with action /login found on /")
	} else {
		if len(login.tokens) != 0 || login.hidden {
			t.Errorf("/login form unexpectedly carries a token/hidden field: %+v", login.names)
		}
		t.Logf("/login form fields: %v (no token field, no hidden input)", login.names)
	}

	// 2) no GET route issues a token
	if commentGet.StatusCode != 404 || loginGet.StatusCode != 404 {
		t.Errorf("GET /comment=%s GET /login=%s, expected 404 (POST-only routes)", commentGet.Status, loginGet.Status)
	}

	// 3) no session cookie anywhere
	for label, e := range map[string]*repro.Exchange{
		"GET /": root, "GET /healthz": healthz, "GET /search": search,
		"GET /comment": commentGet, "GET /login": loginGet, "POST /login": loginPost,
	} {
		if sc := e.Header.Values("Set-Cookie"); len(sc) != 0 {
			t.Errorf("%s set a cookie (%v) - the app is not stateless", label, sc)
		}
	}

	if t.Failed() {
		t.Fatalf("fnd_1a794aa0 NOT reproduced")
	}
	t.Logf("fnd_1a794aa0 REPRODUCED (control absence): 2 POST forms, 0 token fields, 0 hidden inputs, 0 Set-Cookie headers")
	t.Logf("COUNTEREVIDENCE: the app issues no session cookie at all, therefore the classic CSRF impact (abusing a victim's ambient authenticated state) could NOT be demonstrated; no cross-site request was forged. Defence-in-depth gap only.")
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

