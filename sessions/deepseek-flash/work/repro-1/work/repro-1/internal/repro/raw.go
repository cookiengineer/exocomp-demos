package repro

import (
	"bufio"
	"io"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Raw sends a hand-written HTTP request over a plain TCP socket and returns
// the response exactly as received (bounded read). Used where the Go HTTP
// client would normalise or add headers we want total control over (malformed
// request lines, explicit Origin headers).
func Raw(t *testing.T, host, request string) string {
	t.Helper()
	c, err := net.DialTimeout("tcp", host, 5*time.Second)
	if err != nil {
		t.Fatalf("raw dial %s: %v", host, err)
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("raw deadline: %v", err)
	}
	if _, err := io.WriteString(c, request); err != nil {
		t.Fatalf("raw write: %v", err)
	}
	var b strings.Builder
	sc := bufio.NewScanner(c)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		b.WriteString(sc.Text() + "\n")
	}
	if err := sc.Err(); err != nil && b.Len() == 0 {
		t.Fatalf("raw read: %v", err)
	}
	return b.String()
}

// HostOf returns the host:port part of a base URL.
func HostOf(base string) string {
	if u, err := url.Parse(base); err == nil && u.Host != "" {
		return u.Host
	}
	return strings.TrimPrefix(strings.TrimPrefix(base, "http://"), "https://")
}

