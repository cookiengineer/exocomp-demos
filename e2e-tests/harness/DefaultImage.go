package main

import "regexp"
import "strings"

var invalidImageCharacters = regexp.MustCompile(`[^a-z0-9_.-]+`)

func DefaultImage(scenarioName string, containerName string, containerCount int) string {

	suffix := sanitizeName(scenarioName)

	if containerCount > 1 {
		suffix = suffix + "-" + sanitizeName(containerName)
	}

	return "localhost/exocomp-demos-" + suffix + ":latest"

}

func sanitizeName(value string) string {

	value = strings.ToLower(strings.TrimSpace(value))
	value = invalidImageCharacters.ReplaceAllString(value, "-")
	value = strings.Trim(value, "-._")

	if value == "" {
		return "unnamed"
	}

	return value

}

func IsManagedImage(image string) bool {
	return strings.HasPrefix(image, "localhost/exocomp-demos-") || strings.HasPrefix(image, "exocomp-demos-")
}
