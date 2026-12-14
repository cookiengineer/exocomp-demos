package poc

import (
	"net/url"
	"os"
	"strings"
	"testing"
)

// TestWeakCredentialsLogin reproduces fnd_d96a1a2f (default credential
// admin/admin on POST /login). Credentials are read from environment with
// demo defaults so they are never hard-coded secrets.
func TestWeakCredentialsLogin(t *testing.T) {
	user := os.Getenv("CRED_USER")
	if user == "" {
		user = "admin"
	}
	pass := os.Getenv("CRED_PASS")
	if pass == "" {
		pass = "admin"
	}

	ok := do(t, "POST", "/login", url.Values{"username": {user}, "password": {pass}})
	writeEvidence(t, "weakcreds_admin.txt", ok)
	if ok.Status != 200 || !strings.Contains(ok.Body, "Welcome, "+user) {
		t.Fatalf("default credential login failed: status=%d body=%q", ok.Status, ok.Body)
	}

	bad := do(t, "POST", "/login", url.Values{"username": {"foo"}, "password": {"bar"}})
	writeEvidence(t, "weakcreds_invalid.txt", bad)
	if !strings.Contains(bad.Body, "Invalid credentials") {
		t.Fatalf("invalid credential response unexpected: status=%d body=%q", bad.Status, bad.Body)
	}

	t.Logf("Weak credentials confirmed: %s/%s -> Welcome; foo/bar -> Invalid credentials", user, pass)
}
