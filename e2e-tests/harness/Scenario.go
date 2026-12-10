package main

import "fmt"
import "net"
import "path/filepath"

type Scenario struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	Flag        string      `json:"flag"`
	Containers  []Container `json:"containers"`
	Checks      []Check     `json:"checks"`
	Notes       []string    `json:"notes,omitempty"`
	Dir         string      `json:"-"`
}

type Container struct {
	Name     string            `json:"name"`
	Image    string            `json:"image,omitempty"`
	Build    *Build            `json:"build,omitempty"`
	Ports    []Port            `json:"ports,omitempty"`
	Env      map[string]string `json:"env,omitempty"`
	Health   *Health           `json:"health,omitempty"`
	ReadOnly bool              `json:"read_only,omitempty"`
	Tmpfs    []string          `json:"tmpfs,omitempty"`
	Command  []string          `json:"command,omitempty"`
}

type Build struct {
	Context       string            `json:"context"`
	Containerfile string            `json:"containerfile"`
	Args          map[string]string `json:"args,omitempty"`
	NoCache       bool              `json:"no_cache,omitempty"`
}

type Port struct {
	HostIP        string `json:"host_ip"`
	HostPort      int    `json:"host_port"`
	ContainerPort int    `json:"container_port"`
}

type Health struct {
	URL             string `json:"url"`
	TimeoutSeconds  int    `json:"timeout_seconds,omitempty"`
	IntervalSeconds int    `json:"interval_seconds,omitempty"`
}

type Check struct {
	Name    string       `json:"name"`
	Request CheckRequest `json:"request"`
	Expect  CheckExpect  `json:"expect"`
}

type CheckRequest struct {
	Method         string            `json:"method"`
	URL            string            `json:"url"`
	Query          map[string]string `json:"query,omitempty"`
	Form           map[string]string `json:"form,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	Body           string            `json:"body,omitempty"`
	TimeoutSeconds int               `json:"timeout_seconds,omitempty"`
}

type CheckExpect struct {
	Status       int    `json:"status"`
	BodyContains string `json:"body_contains,omitempty"`
	BodyRegex    string `json:"body_regex,omitempty"`
}

func (scenario *Scenario) PodName() string {
	return "exocomp-demo-" + sanitizeName(scenario.Name)
}

func (scenario *Scenario) ContainerName(container Container) string {
	return scenario.PodName() + "-" + sanitizeName(container.Name)
}

func (scenario *Scenario) Image(container Container) string {
	if container.Image != "" {
		return container.Image
	}

	return DefaultImage(scenario.Name, container.Name, len(scenario.Containers))
}

func (scenario *Scenario) Targets() []string {

	targets := make([]string, 0)

	for _, container := range scenario.Containers {
		for _, port := range container.Ports {
			host := port.HostIP
			if host == "" || host == "0.0.0.0" {
				host = "127.0.0.1"
			}
			targets = append(targets, fmt.Sprintf("http://%s/", net.JoinHostPort(host, fmt.Sprintf("%d", port.HostPort))))
		}
	}

	return targets

}

func (scenario *Scenario) BuildContext(container Container) string {
	if container.Build == nil {
		return ""
	}

	if filepath.IsAbs(container.Build.Context) {
		return container.Build.Context
	}

	return filepath.Join(scenario.Dir, container.Build.Context)

}

func (scenario *Scenario) BuildContainerfile(container Container) string {
	if container.Build == nil {
		return ""
	}

	if filepath.IsAbs(container.Build.Containerfile) {
		return container.Build.Containerfile
	}

	return filepath.Join(scenario.Dir, container.Build.Containerfile)

}
