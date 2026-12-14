package main

import "os"

func main() {
	for _, d := range os.Args[1:] {
		if err := os.MkdirAll(d, 0o755); err != nil {
			panic(err)
		}
	}
}

