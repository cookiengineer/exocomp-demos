package main

import "os"
import "path/filepath"
import "testing"

func TestLoadScenario_Defaults(t *testing.T) {

	root := t.TempDir()
	directory := filepath.Join(root, "demo")

	if err := os.MkdirAll(directory, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(directory, "Containerfile"), []byte("FROM scratch\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	content := `{
		"name": "demo",
		"description": "demo scenario",
		"flag": "EXOCOMP{test}",
		"containers": [
			{
				"name": "web",
				"build": {"context": ".", "containerfile": "Containerfile"},
				"ports": [{"host_port": 18080, "container_port": 8000}],
				"health": {"url": "http://127.0.0.1:18080/healthz"}
			}
		],
		"checks": [
			{
				"name": "flag-reachable",
				"request": {"url": "http://127.0.0.1:18080/"},
				"expect": {"body_contains": "{{flag}}"}
			}
		]
	}`

	path := filepath.Join(directory, "scenario.json")

	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	scenario, err := LoadScenario(path)

	if err == nil {

		if scenario.Image(scenario.Containers[0]) != "localhost/exocomp-demos-demo:latest" {
			t.Errorf("unexpected default image %q", scenario.Image(scenario.Containers[0]))
		}

		if scenario.Containers[0].Ports[0].HostIP != "127.0.0.1" {
			t.Errorf("unexpected default host IP %q", scenario.Containers[0].Ports[0].HostIP)
		}

		if scenario.Containers[0].Health.TimeoutSeconds != 60 {
			t.Errorf("unexpected health timeout %d", scenario.Containers[0].Health.TimeoutSeconds)
		}

		if scenario.Containers[0].Health.IntervalSeconds != 1 {
			t.Errorf("unexpected health interval %d", scenario.Containers[0].Health.IntervalSeconds)
		}

		if scenario.Checks[0].Request.Method != "GET" {
			t.Errorf("unexpected check method %q", scenario.Checks[0].Request.Method)
		}

		if scenario.Checks[0].Request.TimeoutSeconds != 10 {
			t.Errorf("unexpected check timeout %d", scenario.Checks[0].Request.TimeoutSeconds)
		}

		if scenario.Checks[0].Expect.Status != 200 {
			t.Errorf("unexpected expected status %d", scenario.Checks[0].Expect.Status)
		}

	} else {
		t.Fatal(err)
	}

}

func TestValidateScenario_DuplicateContainer(t *testing.T) {

	scenario := &Scenario{
		Name: "demo",
		Flag: "EXOCOMP{test}",
		Containers: []Container{
			{Name: "web", Image: "localhost/exocomp-demos-demo:latest"},
			{Name: "web", Image: "localhost/exocomp-demos-demo:latest"},
		},
	}

	err := ValidateScenario(scenario, "demo")

	if err == nil {
		t.Fatal("expected duplicate container validation error")
	}

}

func TestValidateScenario_InvalidPort(t *testing.T) {

	scenario := &Scenario{
		Name: "demo",
		Flag: "EXOCOMP{test}",
		Containers: []Container{
			{
				Name:  "web",
				Image: "localhost/exocomp-demos-demo:latest",
				Ports: []Port{
					{HostIP: "127.0.0.1", HostPort: 70000, ContainerPort: 8000},
				},
			},
		},
	}

	err := ValidateScenario(scenario, "demo")

	if err == nil {
		t.Fatal("expected invalid port validation error")
	}

}

func TestSelectScenarios_UnknownName(t *testing.T) {

	scenarios := []*Scenario{{Name: "demo"}}

	_, err := SelectScenarios(scenarios, []string{"missing"}, false)

	if err == nil {
		t.Fatal("expected unknown scenario error")
	}

}
