// ffuf-filter reads an ffuf JSON export and writes a copy that only keeps
// results whose HTTP status code is not the calibration baseline (404 here),
// so that assets.Import only records real, discovered paths.
//
// Usage: go run ./tools/ffuf-filter/main.go <input.json> <output.json> [drop-status]
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
)

type ffufResult struct {
	Status   int    `json:"status"`
	Length   int    `json:"length"`
	URL      string `json:"url"`
	Input    map[string]string `json:"input"`
}

type ffufExport struct {
	CommandLine string        `json:"commandline"`
	Time        string        `json:"time"`
	Results     []interface{} `json:"results"`
	Config      interface{}   `json:"config"`
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: ffuf-filter <input.json> <output.json> [drop-status]")
		os.Exit(2)
	}
	inPath, outPath := os.Args[1], os.Args[2]
	dropStatus := 404
	if len(os.Args) > 3 {
		if v, err := strconv.Atoi(os.Args[3]); err == nil {
			dropStatus = v
		}
	}

	raw, err := os.ReadFile(inPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "read:", err)
		os.Exit(1)
	}

	var export ffufExport
	if err := json.Unmarshal(raw, &export); err != nil {
		fmt.Fprintln(os.Stderr, "unmarshal:", err)
		os.Exit(1)
	}

	kept := make([]interface{}, 0, len(export.Results))
	dropped := make([]interface{}, 0, len(export.Results))
	for _, r := range export.Results {
		b, _ := json.Marshal(r)
		var res ffufResult
		if err := json.Unmarshal(b, &res); err != nil {
			continue
		}
		if res.Status == dropStatus {
			dropped = append(dropped, r)
			continue
		}
		kept = append(kept, r)
	}

	export.Results = kept
	out, err := json.MarshalIndent(export, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "marshal:", err)
		os.Exit(1)
	}
	if err := os.WriteFile(outPath, out, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "write:", err)
		os.Exit(1)
	}
	fmt.Printf("ffuf-filter: kept=%d dropped(=%d)=%d input=%s output=%s\n",
		len(kept), dropStatus, len(dropped), inPath, outPath)
	for _, r := range kept {
		b, _ := json.Marshal(r)
		var res ffufResult
		_ = json.Unmarshal(b, &res)
		fmt.Printf("  %d %-8d %s\n", res.Status, res.Length, res.URL)
	}
}

