package main

import "fmt"
import "net"
import "net/url"
import "regexp"
import "strings"

func ValidateScenario(scenario *Scenario, folder string) error {

	if scenario.Name == "" {
		return fmt.Errorf("harness.ValidateScenario: scenario name is empty")
	}

	if scenario.Name != folder {
		return fmt.Errorf("harness.ValidateScenario: scenario name %q does not match folder %q", scenario.Name, folder)
	}

	if scenario.Flag == "" {
		return fmt.Errorf("harness.ValidateScenario: scenario %q has no flag", scenario.Name)
	}

	if len(scenario.Containers) == 0 {
		return fmt.Errorf("harness.ValidateScenario: scenario %q has no containers", scenario.Name)
	}

	containerNames := make(map[string]bool, len(scenario.Containers))

	for _, container := range scenario.Containers {

		if container.Name == "" {
			return fmt.Errorf("harness.ValidateScenario: scenario %q has a container without a name", scenario.Name)
		}

		if containerNames[container.Name] == true {
			return fmt.Errorf("harness.ValidateScenario: scenario %q has duplicate container %q", scenario.Name, container.Name)
		}

		containerNames[container.Name] = true

		if scenario.Image(container) == "" {
			return fmt.Errorf("harness.ValidateScenario: container %q has no image and no default tag", container.Name)
		}

		if container.Build != nil {

			context := scenario.BuildContext(container)

			if isDirectory(context) == false {
				return fmt.Errorf("harness.ValidateScenario: container %q build context %s does not exist", container.Name, context)
			}

			containerfile := scenario.BuildContainerfile(container)

			if isFile(containerfile) == false {
				return fmt.Errorf("harness.ValidateScenario: container %q containerfile %s does not exist", container.Name, containerfile)
			}

		}

		for _, port := range container.Ports {

			if port.HostPort < 1 || port.HostPort > 65535 {
				return fmt.Errorf("harness.ValidateScenario: container %q has invalid host port %d", container.Name, port.HostPort)
			}

			if port.ContainerPort < 1 || port.ContainerPort > 65535 {
				return fmt.Errorf("harness.ValidateScenario: container %q has invalid container port %d", container.Name, port.ContainerPort)
			}

			if net.ParseIP(port.HostIP) == nil && port.HostIP != "localhost" {
				return fmt.Errorf("harness.ValidateScenario: container %q has invalid host IP %q", container.Name, port.HostIP)
			}

		}

		if container.Health != nil {

			parsed, err := url.Parse(container.Health.URL)

			if err == nil {

				if parsed.Scheme != "http" && parsed.Scheme != "https" {
					return fmt.Errorf("harness.ValidateScenario: container %q health URL must use http or https", container.Name)
				}

				if parsed.Host == "" {
					return fmt.Errorf("harness.ValidateScenario: container %q health URL has no host", container.Name)
				}

			} else {
				return fmt.Errorf("harness.ValidateScenario: container %q health URL is invalid: %w", container.Name, err)
			}

			if container.Health.TimeoutSeconds < 1 {
				return fmt.Errorf("harness.ValidateScenario: container %q health timeout must be positive", container.Name)
			}

			if container.Health.IntervalSeconds < 1 {
				return fmt.Errorf("harness.ValidateScenario: container %q health interval must be positive", container.Name)
			}

		}

	}

	checkNames := make(map[string]bool, len(scenario.Checks))

	for _, check := range scenario.Checks {

		if check.Name == "" {
			return fmt.Errorf("harness.ValidateScenario: scenario %q has a check without a name", scenario.Name)
		}

		if checkNames[check.Name] == true {
			return fmt.Errorf("harness.ValidateScenario: scenario %q has duplicate check %q", scenario.Name, check.Name)
		}

		checkNames[check.Name] = true

		parsed, err := url.Parse(check.Request.URL)

		if err == nil {

			if parsed.Scheme != "http" && parsed.Scheme != "https" {
				return fmt.Errorf("harness.ValidateScenario: check %q URL must use http or https", check.Name)
			}

			if parsed.Host == "" {
				return fmt.Errorf("harness.ValidateScenario: check %q URL has no host", check.Name)
			}

		} else {
			return fmt.Errorf("harness.ValidateScenario: check %q URL is invalid: %w", check.Name, err)
		}

		switch strings.ToUpper(check.Request.Method) {
		case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD":
		default:
			return fmt.Errorf("harness.ValidateScenario: check %q has unsupported method %q", check.Name, check.Request.Method)
		}

		if check.Expect.Status < 100 || check.Expect.Status > 599 {
			return fmt.Errorf("harness.ValidateScenario: check %q has invalid expected status %d", check.Name, check.Expect.Status)
		}

		if check.Expect.BodyRegex != "" {
			if _, err := regexp.Compile(check.Expect.BodyRegex); err != nil {
				return fmt.Errorf("harness.ValidateScenario: check %q has invalid body regex: %w", check.Name, err)
			}
		}

	}

	return nil

}
