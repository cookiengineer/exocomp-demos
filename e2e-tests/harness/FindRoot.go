package main

import "fmt"
import "os"
import "path/filepath"

func FindRoot(flagRoot string) (string, error) {

	if flagRoot != "" {
		return absoluteDirectory(flagRoot)
	}

	if environmentRoot := os.Getenv("EXOCOMP_DEMOS_ROOT"); environmentRoot != "" {
		return absoluteDirectory(environmentRoot)
	}

	directory, err := os.Getwd()

	if err == nil {

		origin := directory

		for {

			if filepath.Base(directory) == "e2e-tests" && isDirectory(filepath.Join(directory, "scenarios")) {
				return directory, nil
			}

			if isDirectory(filepath.Join(directory, "e2e-tests", "scenarios")) {
				return filepath.Join(directory, "e2e-tests"), nil
			}

			parent := filepath.Dir(directory)

			if parent == directory {
				break
			}

			directory = parent

		}

		return "", fmt.Errorf("harness.FindRoot: cannot find e2e-tests/scenarios from %s; use --root", origin)

	} else {
		return "", fmt.Errorf("harness.FindRoot: cannot determine working directory: %w", err)
	}

}

func absoluteDirectory(path string) (string, error) {

	absolute, err := filepath.Abs(path)

	if err == nil {

		if isDirectory(absolute) {
			return absolute, nil
		} else {
			return "", fmt.Errorf("harness.FindRoot: %s is not a directory", absolute)
		}

	} else {
		return "", fmt.Errorf("harness.FindRoot: cannot resolve %s: %w", path, err)
	}

}

func isDirectory(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func isFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}
