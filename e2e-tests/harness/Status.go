package main

import "encoding/json"
import "fmt"
import "os"
import "strings"
import "text/tabwriter"
import "time"

type StatusContainer struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Health string `json:"health"`
}

type StatusScenario struct {
	Name       string            `json:"name"`
	Pod        string            `json:"pod"`
	State      string            `json:"state"`
	Containers []StatusContainer `json:"containers"`
	Targets    []string          `json:"targets"`
	Images     []string          `json:"images"`
}

func CollectStatuses(podman *Podman, scenarios []*Scenario) ([]StatusScenario, error) {

	statuses := make([]StatusScenario, 0, len(scenarios))

	for _, scenario := range scenarios {

		status, err := CollectStatus(podman, scenario)

		if err == nil {
			statuses = append(statuses, status)
		} else {
			return nil, err
		}

	}

	return statuses, nil

}

func CollectStatus(podman *Podman, scenario *Scenario) (StatusScenario, error) {

	status := StatusScenario{
		Name:       scenario.Name,
		Pod:        scenario.PodName(),
		State:      "stopped",
		Containers: make([]StatusContainer, 0, len(scenario.Containers)),
		Targets:    scenario.Targets(),
		Images:     make([]string, 0, len(scenario.Containers)),
	}

	for _, container := range scenario.Containers {
		status.Images = append(status.Images, scenario.Image(container))
	}

	exists, err := podman.Exists("pod", scenario.PodName())

	if err != nil {
		return status, err
	}

	if exists == false {

		for _, container := range scenario.Containers {
			status.Containers = append(status.Containers, StatusContainer{
				Name:   container.Name,
				State:  "missing",
				Health: "-",
			})
		}

		return status, nil

	}

	podState, err := podman.PodState(scenario.PodName())

	if err == nil {
		status.State = podState
	} else {
		status.State = "error"
	}

	for _, container := range scenario.Containers {

		containerStatus := StatusContainer{
			Name:   container.Name,
			State:  "unknown",
			Health: "-",
		}

		state, err := podman.ContainerState(scenario.ContainerName(container))

		if err == nil {
			containerStatus.State = state
		}

		if container.Health != nil && status.State == "running" && containerStatus.State == "running" {
			containerStatus.Health = ProbeHealth(container.Health.URL, 2*time.Second)
		}

		status.Containers = append(status.Containers, containerStatus)

	}

	return status, nil

}

func PrintStatuses(statuses []StatusScenario) {

	writer := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)

	fmt.Fprintln(writer, "SCENARIO\tSTATE\tCONTAINERS\tHEALTH\tTARGET")

	for _, status := range statuses {

		containers := make([]string, 0, len(status.Containers))
		health := "-"

		for _, container := range status.Containers {

			containers = append(containers, container.Name+"="+container.State)

			if container.Health == "fail" || strings.HasPrefix(container.Health, "http-") {
				health = container.Health
			} else if container.Health == "ok" && health == "-" {
				health = "ok"
			}

		}

		target := "-"

		if len(status.Targets) > 0 {
			target = status.Targets[0]
		}

		fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%s\n", status.Name, status.State, strings.Join(containers, ","), health, target)

	}

	writer.Flush()

}

func PrintStatusesJSON(statuses []StatusScenario) error {

	content, err := json.MarshalIndent(statuses, "", "  ")

	if err == nil {
		fmt.Println(string(content))
		return nil
	} else {
		return fmt.Errorf("harness.PrintStatusesJSON: cannot encode status: %w", err)
	}

}
