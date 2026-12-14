package main

import (
	"fmt"
	"os"
)

func main() {
	wd, err := os.Getwd()
	fmt.Println("cwd:", wd, err)
	ents, err := os.ReadDir(".")
	fmt.Println("readdir .:", err)
	for _, e := range ents {
		fmt.Println("  -", e.Name(), e.IsDir())
	}
}

