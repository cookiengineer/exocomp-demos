package main

import "fmt"
import "net"
import "os"
import "sort"
import "strings"
import "time"

type StartOptions struct {
	Refresh bool
	DryRun  bool
}

func StartScenarios(podman *Podman, scenarios []*Scenario, options StartOptions) error {

	for _, scenario := range scenarios {

		if err := StartScenario(podman, scenario, options); err != nil {
			return err
		}

	}

	return nil

}

func BuildScenarios(podman *Podman, scenarios []*Scenario) error {

	for _, scenario := range scenarios {

		if err := BuildScenario(podman, scenario); err != nil {
			return err
		}

	}

	return nil

}

func BuildScenario(podman *Podman, scenario *Scenario) error {

	built := 0

	for _, container := range scenario.Containers {

		if container.Build == nil {
			continue
		}

		if err := buildImage(podman, scenario, container); err != nil {
			return err
		}

		built = built + 1

	}

	if built == 0 {
		fmt.Printf("%s: no buildable containers\n", scenario.Name)
		return nil
	}

	if podman.DryRun == false {

		exists, err := podman.Exists("pod", scenario.PodName())

		if err == nil && exists == true {
			fmt.Printf("%s: images updated; run `harness start %s --refresh` to recreate the existing pod\n", scenario.Name, scenario.Name)
		}

	}

	return nil

}

func StartScenario(podman *Podman, scenario *Scenario, options StartOptions) error {

	podName := scenario.PodName()

	exists, err := podman.Exists("pod", podName)

	if err != nil {
		return err
	}

	if exists == true {

		state, err := podman.PodState(podName)

		if err != nil {
			return err
		}

		if state == "running" && options.Refresh == false {

			fmt.Printf("%s: already running\n", scenario.Name)
			printScenarioImages(scenario)
			printScenarioTargets(scenario)
			printScenarioNotes(scenario)

			return nil

		}

	}

	if options.DryRun == false {

		if err := checkScenarioImages(podman, scenario); err != nil {
			return err
		}

	}

	if exists == true {

		fmt.Printf("%s: removing existing pod %s\n", scenario.Name, podName)

		if _, err := podman.Run(2*time.Minute, "pod", "rm", "-f", podName); err != nil {
			return err
		}

	}

	if options.DryRun == false {

		if err := checkPortsAvailable(scenario); err != nil {
			return err
		}

	}

	podArguments := []string{
		"pod", "create",
		"--name", podName,
		"--label", "io.exocomp.demo.scenario=" + scenario.Name,
	}

	for _, container := range scenario.Containers {
		for _, port := range container.Ports {
			podArguments = append(podArguments, "--publish", fmt.Sprintf("%s:%d:%d", port.HostIP, port.HostPort, port.ContainerPort))
		}
	}

	if _, err := podman.Run(5*time.Minute, podArguments...); err != nil {
		return err
	}

	for _, container := range scenario.Containers {

		if err := runContainer(podman, scenario, container); err != nil {
			printPodLogs(podman, scenario)
			return err
		}

	}

	for _, container := range scenario.Containers {

		if container.Health != nil {

			fmt.Printf("%s: waiting for %s health at %s\n", scenario.Name, container.Name, container.Health.URL)

			if err := WaitHealth(container.Health, options.DryRun); err != nil {
				printPodLogs(podman, scenario)
				return err
			}

		} else if options.DryRun == false {

			if err := WaitContainerRunning(podman, scenario.ContainerName(container), 60*time.Second); err != nil {
				printPodLogs(podman, scenario)
				return err
			}

		}

	}

	fmt.Printf("%s: running\n", scenario.Name)
	printScenarioImages(scenario)
	printScenarioTargets(scenario)
	printScenarioNotes(scenario)

	return nil

}

func buildImage(podman *Podman, scenario *Scenario, container Container) error {

	if container.Build == nil {
		return nil
	}

	image := scenario.Image(container)
	context := scenario.BuildContext(container)
	containerfile := scenario.BuildContainerfile(container)

	arguments := []string{
		"build",
		"-t", image,
		"-f", containerfile,
		"--pull=missing",
	}

	if container.Build.NoCache == true {
		arguments = append(arguments, "--no-cache")
	}

	for _, key := range sortedKeys(container.Build.Args) {
		arguments = append(arguments, "--build-arg", key+"="+container.Build.Args[key])
	}

	arguments = append(arguments, context)

	fmt.Printf("%s: building image %s\n", scenario.Name, image)

	return podman.Stream(30*time.Minute, arguments...)

}

func runContainer(podman *Podman, scenario *Scenario, container Container) error {

	arguments := []string{
		"run", "-d",
		"--pod", scenario.PodName(),
		"--name", scenario.ContainerName(container),
		"--label", "io.exocomp.demo.scenario=" + scenario.Name,
		"--label", "io.exocomp.demo.container=" + container.Name,
		"--pull=missing",
	}

	if container.ReadOnly == true {
		arguments = append(arguments, "--read-only")
	}

	for _, tmpfs := range container.Tmpfs {
		arguments = append(arguments, "--tmpfs", tmpfs)
	}

	environment := map[string]string{
		"DEMO_FLAG": scenario.Flag,
	}

	for key, value := range container.Env {
		environment[key] = value
	}

	for _, key := range sortedKeys(environment) {
		arguments = append(arguments, "--env", key+"="+environment[key])
	}

	arguments = append(arguments, scenario.Image(container))
	arguments = append(arguments, container.Command...)

	_, err := podman.Run(5*time.Minute, arguments...)

	return err

}

func checkScenarioImages(podman *Podman, scenario *Scenario) error {

	missing := make([]string, 0)

	for _, container := range scenario.Containers {

		if container.Build == nil {
			continue
		}

		image := scenario.Image(container)

		imageExists, err := podman.Exists("image", image)

		if err != nil {
			return err
		}

		if imageExists == false {
			missing = append(missing, image)
		}

	}

	if len(missing) > 0 {
		return fmt.Errorf("harness.StartScenario: scenario %q is missing image %s; run `harness build %s` first", scenario.Name, strings.Join(missing, ", "), scenario.Name)
	}

	return nil

}

func checkPortsAvailable(scenario *Scenario) error {

	for _, container := range scenario.Containers {
		for _, port := range container.Ports {

			address := net.JoinHostPort(port.HostIP, fmt.Sprintf("%d", port.HostPort))

			listener, err := net.Listen("tcp", address)

			if err == nil {
				listener.Close()
			} else {
				return fmt.Errorf("harness.StartScenario: host port %s is already in use: %w", address, err)
			}

		}
	}

	return nil

}

func printScenarioImages(scenario *Scenario) {

	for _, container := range scenario.Containers {
		fmt.Printf("  image:  %s\n", scenario.Image(container))
	}

}

func printScenarioTargets(scenario *Scenario) {

	for _, target := range scenario.Targets() {
		fmt.Printf("  target: %s\n", target)
	}

}

func printScenarioNotes(scenario *Scenario) {

	for _, note := range scenario.Notes {
		fmt.Printf("  note:   %s\n", note)
	}

}

func printPodLogs(podman *Podman, scenario *Scenario) {

	for _, container := range scenario.Containers {

		name := scenario.ContainerName(container)
		output, err := podman.Run(30*time.Second, "logs", "--tail", "50", name)

		if err == nil {

			if strings.TrimSpace(output) != "" {
				fmt.Fprintf(os.Stderr, "\n--- %s logs ---\n%s\n", name, output)
			}

		}

	}

}

func sortedKeys(values map[string]string) []string {

	keys := make([]string, 0, len(values))

	for key := range values {
		keys = append(keys, key)
	}

	sort.Strings(keys)

	return keys

}
