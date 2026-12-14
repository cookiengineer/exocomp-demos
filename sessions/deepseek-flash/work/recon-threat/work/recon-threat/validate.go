package main

import (
	"encoding/json"
	"fmt"
	"os"
)

func main() {
	for _, p := range os.Args[1:] {
		b, err := os.ReadFile(p)
		if err != nil {
			fmt.Printf("FAIL %s: %v\n", p, err)
			continue
		}
		var v any
		if err := json.Unmarshal(b, &v); err != nil {
			fmt.Printf("FAIL %s: %v\n", p, err)
			continue
		}
		fmt.Printf("OK   %s (%d bytes valid json)\n", p, len(b))
	}
}

