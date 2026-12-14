package reprotest

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"testing"
	"time"
)

// TargetBaseURL returns the in-scope target base URL. Kept in an environment
// variable so the reproduction never hard-codes secrets/credentials and can be
// pointed at another instance of the same lab target.
func TargetBaseURL() string {
	if v := os.Getenv("REPRO_TARGET_URL"); v != "" {
		return v
	}
	return ""
}

func client(host string) *http.Client {
	tr := &http.Transport{
		DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
	}
	return &http.Client{Timeout: 15 * time.Second, Transport: tr}
}

func probe(name string, host string) map[string]any {
	out := map[string]any{"name": name, "host": host}
	c, err := net.DialTimeout("tcp", host, 3*time.Second)
	if err != nil {
		out["error"] = err.Error()
		return out
	}
	defer c.Close()
	out["dial"] = "ok"
	return out
}

func TestProbe(t *testing.T) {
	base := TargetBaseURL()
	t.Logf("REPRO_TARGET_URL=%q", base)
	host := "127.0.0.1:18080"
	b, _ := json.MarshalIndent([]any{
		probe("tcp", host),
	}, "", "  ")
	t.Logf("%s", b)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", "http://"+host+"/", nil)
	if err != nil {
		t.Logf("req build error: %v", err)
		return
	}
	resp, err := client(host).Do(req)
	if err != nil {
		t.Logf("GET / error: %v", err)
		return
	}
	defer resp.Body.Close()
	t.Logf("GET / status=%s server=%q", resp.Status, resp.Header.Get("Server"))
}

