package main

import "encoding/json"
import "fmt"
import "os"
import "path/filepath"

func LoadScenario(path string) (*Scenario, error) {

	content, err := os.ReadFile(path)

	if err == nil {

		scenario := &Scenario{}

		err = json.Unmarshal(content, scenario)

		if err == nil {

			directory, err := filepath.Abs(filepath.Dir(path))

			if err == nil {

				scenario.Dir = directory
				folder := filepath.Base(directory)

				if scenario.Name == "" {
					scenario.Name = folder
				}

				for index := range scenario.Containers {
					applyContainerDefaults(scenario, &scenario.Containers[index])
				}

				for index := range scenario.Checks {
					applyCheckDefaults(&scenario.Checks[index])
				}

				if err := ValidateScenario(scenario, folder); err != nil {
					return nil, err
				}

				return scenario, nil

			} else {
				return nil, fmt.Errorf("harness.LoadScenario: cannot resolve %s: %w", path, err)
			}

		} else {
			return nil, fmt.Errorf("harness.LoadScenario: cannot parse %s: %w", path, err)
		}

	} else {
		return nil, fmt.Errorf("harness.LoadScenario: cannot read %s: %w", path, err)
	}

}

func applyContainerDefaults(scenario *Scenario, container *Container) {

	if container.Image == "" {
		container.Image = DefaultImage(scenario.Name, container.Name, len(scenario.Containers))
	}

	if container.Build != nil {

		if container.Build.Context == "" {
			container.Build.Context = "."
		}

		if container.Build.Containerfile == "" {
			container.Build.Containerfile = "Containerfile"
		}

	}

	for index := range container.Ports {
		if container.Ports[index].HostIP == "" {
			container.Ports[index].HostIP = "127.0.0.1"
		}
	}

	if container.Health != nil {

		if container.Health.TimeoutSeconds == 0 {
			container.Health.TimeoutSeconds = 60
		}

		if container.Health.IntervalSeconds == 0 {
			container.Health.IntervalSeconds = 1
		}

	}

}

func applyCheckDefaults(check *Check) {

	if check.Request.Method == "" {
		check.Request.Method = "GET"
	}

	if check.Request.TimeoutSeconds == 0 {
		check.Request.TimeoutSeconds = 10
	}

	if check.Expect.Status == 0 {
		check.Expect.Status = 200
	}

}
