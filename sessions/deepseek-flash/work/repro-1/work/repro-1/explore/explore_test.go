package explore

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

const base = "http://127.0.0.1:18080"

func get(t *testing.T, rawURL string) {
	t.Helper()
	c := &http.Client{Timeout: 20 * time.Second}
	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		t.Logf("REQ %s -> newrequest err %v", rawURL, err)
		return
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Logf("REQ %s -> err %v", rawURL, err)
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	t.Logf("REQ %s\n  status=%s headers=%v\n  body(%d)=%q", rawURL, resp.Status, resp.Header, len(body), trunc(string(body), 900))
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n] + "...[truncated]"
	}
	return s
}

func TestExplore(t *testing.T) {
	// --- /ping ---
	get(t, base+"/ping?host=127.0.0.1")
	get(t, base+"/ping?host="+url.QueryEscape("127.0.0.1;echo exocomp-probe"))
	get(t, base+"/ping?host="+url.QueryEscape("127.0.0.1;id"))
	get(t, base+"/ping?host="+url.QueryEscape("127.0.0.1;uname -s"))
	// --- /download ---
	get(t, base+"/download?file=welcome.txt")
	get(t, base+"/download?file=../../../../etc/passwd")
	get(t, base+"/download?file=does-not-exist-xyz.txt")
	// --- /search ---
	get(t, base+"/search?q=Welcome")
	get(t, base+"/search?q="+url.QueryEscape("'"))
	get(t, base+"/search?q="+url.QueryEscape("' OR '1'='1"))
	get(t, base+"/search?q="+url.QueryEscape("x' AND '1'='2"))
	get(t, base+"/search?q="+url.QueryEscape("' UNION SELECT 999,'exocomp-union-proof','z'--"))
	get(t, base+"/search?q="+url.QueryEscape("' UNION SELECT 1,2,3--"))
	// --- misc ---
	get(t, base+"/")
	get(t, base+"/healthz")
	get(t, base+"/comment")
	get(t, base+"/login")
	get(t, base+"/robots.txt")

	// HEAD
	req, _ := http.NewRequest("HEAD", base+"/", nil)
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err == nil {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Logf("HEAD / status=%s body=%q", resp.Status, trunc(string(b), 400))
	} else {
		t.Logf("HEAD / err=%v", err)
	}

	// TLS dial
	conn, err := net.DialTimeout("tcp", "127.0.0.1:18080", 5*time.Second)
	if err != nil {
		t.Logf("tcp dial err %v", err)
	} else {
		conn.Close()
	}

	// Raw malformed request
	raw, err := net.DialTimeout("tcp", "127.0.0.1:18080", 5*time.Second)
	if err != nil {
		t.Logf("raw dial err %v", err)
		return
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(8 * time.Second))
	fmt.Fprint(raw, "GARBAGE-REQUEST-LINE exocomp\r\nHost: 127.0.0.1:18080\r\nConnection: close\r\n\r\n")
	b, _ := io.ReadAll(raw)
	t.Logf("RAW malformed -> %q", trunc(string(b), 600))

	// Origin header
	req2, _ := http.NewRequest("GET", base+"/", nil)
	req2.Header.Set("Origin", "http://example.invalid")
	resp2, err := (&http.Client{Timeout: 10 * time.Second}).Do(req2)
	if err == nil {
		resp2.Body.Close()
		t.Logf("Origin request headers=%v", resp2.Header)
	}

	// Search form presence
	c := &http.Client{Timeout: 10 * time.Second}
	r3, err := c.Get(base + "/")
	if err == nil {
		bb, _ := io.ReadAll(r3.Body)
		r3.Body.Close()
		t.Logf("root has hidden input: %v", strings.Contains(string(bb), "hidden"))
	}
}

