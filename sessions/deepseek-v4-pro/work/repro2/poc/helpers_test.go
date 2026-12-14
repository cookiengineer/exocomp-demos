package poc

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func targetBase(t *testing.T) string {
	t.Helper()
	base := os.Getenv("TARGET")
	if base == "" {
		base = "http://127.0.0.1:18080"
	}
	return strings.TrimRight(base, "/")
}

// moduleRoot walks up from this test file to the directory containing go.mod
// so evidence is always written to a stable, predictable location regardless
// of the directory go test is invoked from.
func moduleRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate source file")
	}
	dir := filepath.Dir(file)
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found while locating module root")
		}
		dir = parent
	}
}

// exchange captures a single HTTP request/response round trip.
type exchange struct {
	method  string
	url     string
	form    url.Values
	status  int
	body    string
	reqRaw  []byte
	respRaw []byte
}

// do performs a request and returns the full exchange. If the target is not
// reachable the test is skipped rather than failing unpredictably.
func do(t *testing.T, method, rawURL string, form url.Values) exchange {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, rawURL, body)
	if err != nil {
		t.Fatalf("build request %s %s: %v", method, rawURL, err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	reqRaw, err := httputil.DumpRequestOut(req, true)
	if err != nil {
		t.Fatalf("dump request: %v", err)
	}

	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Skipf("target unavailable (%s): %v", rawURL, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}

	var respRaw bytes.Buffer
	fmt.Fprintf(&respRaw, "%s %s\r\n", resp.Proto, resp.Status)
	resp.Header.Write(&respRaw)
	respRaw.WriteString("\r\n")
	respRaw.Write(data)

	return exchange{
		method:  method,
		url:     rawURL,
		form:    form,
		status:  resp.StatusCode,
		body:    string(data),
		reqRaw:  reqRaw,
		respRaw: respRaw.Bytes(),
	}
}

// saveEvidence writes the raw request and response of an exchange to the
// ./evidence directory (anchored at the module root) using a predictable
// naming scheme.
func saveEvidence(t *testing.T, name string, ex exchange) {
	t.Helper()
	dir := filepath.Join(moduleRoot(t), "evidence")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	reqPath := filepath.Join(dir, name+".request.txt")
	respPath := filepath.Join(dir, name+".response.txt")
	if err := os.WriteFile(reqPath, ex.reqRaw, 0o644); err != nil {
		t.Fatalf("write %s: %v", reqPath, err)
	}
	if err := os.WriteFile(respPath, ex.respRaw, 0o644); err != nil {
		t.Fatalf("write %s: %v", respPath, err)
	}
	t.Logf("evidence saved: %s (%d bytes), %s (%d bytes)", reqPath, len(ex.reqRaw), respPath, len(ex.respRaw))
}

