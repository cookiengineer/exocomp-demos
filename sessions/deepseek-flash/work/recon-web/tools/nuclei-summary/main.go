// nuclei-summary condenses a nuclei JSONL export into a compact table:
// template id, severity, matcher name, matched-at and count.
//
// Usage: go run ./tools/nuclei-summary/main.go ./scans/nuclei_recon.jsonl
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

type record struct {
	TemplateID  string `json:"template-id"`
	MatcherName string `json:"matcher-name"`
	MatchedAt   string `json:"matched-at"`
	Type        string `json:"type"`
	URL         string `json:"url"`
	Info        struct {
		Name     string   `json:"name"`
		Severity string   `json:"severity"`
		Tags     []string `json:"tags"`
	} `json:"info"`
	ExtractedResults []string `json:"extracted-results"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: nuclei-summary <nuclei.jsonl>")
		os.Exit(2)
	}
	f, err := os.Open(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "open:", err)
		os.Exit(1)
	}
	defer f.Close()

	counts := map[string]int{}
	sev := map[string]string{}
	name := map[string]string{}
	var order []string

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<20), 1<<22)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var r record
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			fmt.Fprintln(os.Stderr, "skip unparsable line:", err)
			continue
		}
		key := r.TemplateID
		if r.MatcherName != "" {
			key += "#" + r.MatcherName
		}
		if _, ok := counts[key]; !ok {
			order = append(order, key)
			sev[key] = r.Info.Severity
			name[key] = r.Info.Name
		}
		counts[key]++
		if strings.HasPrefix(r.MatchedAt, "http") && !strings.Contains(r.MatchedAt, "127.0.0.1:18080") {
			fmt.Fprintf(os.Stderr, "WARN out-of-target match: %s\n", r.MatchedAt)
		}
	}
	if err := sc.Err(); err != nil {
		fmt.Fprintln(os.Stderr, "scan:", err)
		os.Exit(1)
	}

	sort.Strings(order)
	fmt.Printf("%-70s %-8s %5s  %s\n", "TEMPLATE", "SEVERITY", "COUNT", "NAME")
	for _, k := range order {
		fmt.Printf("%-70s %-8s %5d  %s\n", k, sev[k], counts[k], name[k])
	}
	fmt.Printf("total matcher groups: %d\n", len(order))
}

