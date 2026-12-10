package main

import "fmt"
import "path/filepath"
import "sort"
import "strings"

func DiscoverScenarios(root string) ([]*Scenario, error) {

	paths, err := filepath.Glob(filepath.Join(root, "scenarios", "*", "scenario.json"))

	if err == nil {

		sort.Strings(paths)

		scenarios := make([]*Scenario, 0, len(paths))

		for _, path := range paths {

			scenario, err := LoadScenario(path)

			if err == nil {
				scenarios = append(scenarios, scenario)
			} else {
				return nil, err
			}

		}

		if len(scenarios) == 0 {
			return nil, fmt.Errorf("harness.DiscoverScenarios: no scenarios found in %s", filepath.Join(root, "scenarios"))
		}

		return scenarios, nil

	} else {
		return nil, fmt.Errorf("harness.DiscoverScenarios: cannot scan %s: %w", root, err)
	}

}

func SelectScenarios(scenarios []*Scenario, names []string, selectAll bool) ([]*Scenario, error) {

	if selectAll == true || len(names) == 0 {
		return scenarios, nil
	}

	byName := make(map[string]*Scenario, len(scenarios))

	for _, scenario := range scenarios {
		byName[scenario.Name] = scenario
	}

	selected := make([]*Scenario, 0, len(names))
	seen := make(map[string]bool, len(names))

	for _, name := range names {

		if seen[name] == false {

			scenario, ok := byName[name]

			if ok == true {
				selected = append(selected, scenario)
				seen[name] = true
			} else {
				return nil, fmt.Errorf("harness.SelectScenarios: unknown scenario %q (available: %s)", name, strings.Join(ScenarioNames(scenarios), ", "))
			}

		}

	}

	return selected, nil

}

func ScenarioNames(scenarios []*Scenario) []string {

	names := make([]string, 0, len(scenarios))

	for _, scenario := range scenarios {
		names = append(names, scenario.Name)
	}

	return names

}
