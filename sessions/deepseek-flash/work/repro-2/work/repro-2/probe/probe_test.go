package probe

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"testing"
	"time"
)

func TestProbeHealthz(t *testing.T) {
	target := os.Getenv("REPRO_TARGET_URL")
	if target == "" {
		target = "http://127.0.0.1:18080"
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(target + "/healthz")
	if err != nil {
		t.Fatalf("connect failed: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	fmt.Printf("PROBE status=%d body=%q\n", resp.StatusCode, string(b))
}
