package main

import (
	"fmt"
	"os"
)

func main() {
	dir := "./poc/evidence"
	if err := os.RemoveAll(dir); err != nil {
		fmt.Println("cleanup error:", err)
		os.Exit(1)
	}
	fmt.Println("removed", dir)
}

