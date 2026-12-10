package main

import "flag"
import "fmt"
import "os"

func main() {

	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	command := os.Args[1]

	var err error

	switch command {

	case "list":
		err = runList(os.Args[2:])

	case "build":
		err = runBuild(os.Args[2:])

	case "start":
		err = runStart(os.Args[2:])

	case "stop":
		err = runStop(os.Args[2:])

	case "status":
		err = runStatus(os.Args[2:])

	case "check":
		err = runCheck(os.Args[2:])

	case "help", "-h", "--help":
		usage()
		return

	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", command)
		usage()
		os.Exit(2)

	}

	if err != nil {
		fmt.Fprintln(os.Stderr, "harness:", err)
		os.Exit(1)
	}

}

func runList(arguments []string) error {

	flags := flag.NewFlagSet("list", flag.ContinueOnError)
	rootFlag := flags.String("root", "", "path to the e2e-tests directory")

	if err := flags.Parse(arguments); err != nil {
		return err
	}

	root, err := FindRoot(*rootFlag)

	if err != nil {
		return err
	}

	scenarios, err := DiscoverScenarios(root)

	if err != nil {
		return err
	}

	for _, scenario := range scenarios {

		fmt.Printf("%s\n", scenario.Name)
		fmt.Printf("  %s\n", scenario.Description)

		for _, container := range scenario.Containers {
			fmt.Printf("  image:  %s\n", scenario.Image(container))
		}

		for _, target := range scenario.Targets() {
			fmt.Printf("  target: %s\n", target)
		}

	}

	return nil

}

func runBuild(arguments []string) error {

	flags := flag.NewFlagSet("build", flag.ContinueOnError)
	rootFlag := flags.String("root", "", "path to the e2e-tests directory")
	allFlag := flags.Bool("all", false, "build all scenarios")
	dryRunFlag := flags.Bool("dry-run", false, "print podman commands without executing them")

	if err := flags.Parse(arguments); err != nil {
		return err
	}

	root, err := FindRoot(*rootFlag)

	if err != nil {
		return err
	}

	scenarios, err := loadSelectedScenarios(root, flags.Args(), *allFlag)

	if err != nil {
		return err
	}

	podman, err := NewPodman(*dryRunFlag)

	if err != nil {
		return err
	}

	return BuildScenarios(podman, scenarios)

}

func runStart(arguments []string) error {

	flags := flag.NewFlagSet("start", flag.ContinueOnError)
	rootFlag := flags.String("root", "", "path to the e2e-tests directory")
	refreshFlag := flags.Bool("refresh", false, "remove and recreate running scenario pods")
	allFlag := flags.Bool("all", false, "start all scenarios")
	dryRunFlag := flags.Bool("dry-run", false, "print podman commands without executing them")

	if err := flags.Parse(arguments); err != nil {
		return err
	}

	root, err := FindRoot(*rootFlag)

	if err != nil {
		return err
	}

	scenarios, err := loadSelectedScenarios(root, flags.Args(), *allFlag)

	if err != nil {
		return err
	}

	podman, err := NewPodman(*dryRunFlag)

	if err != nil {
		return err
	}

	return StartScenarios(podman, scenarios, StartOptions{
		Refresh: *refreshFlag,
		DryRun:  *dryRunFlag,
	})

}

func runStop(arguments []string) error {

	flags := flag.NewFlagSet("stop", flag.ContinueOnError)
	rootFlag := flags.String("root", "", "path to the e2e-tests directory")
	allFlag := flags.Bool("all", false, "stop all scenarios")
	imagesFlag := flags.Bool("images", false, "also remove harness-managed images")
	dryRunFlag := flags.Bool("dry-run", false, "print podman commands without executing them")

	if err := flags.Parse(arguments); err != nil {
		return err
	}

	root, err := FindRoot(*rootFlag)

	if err != nil {
		return err
	}

	scenarios, err := loadSelectedScenarios(root, flags.Args(), *allFlag)

	if err != nil {
		return err
	}

	podman, err := NewPodman(*dryRunFlag)

	if err != nil {
		return err
	}

	return StopScenarios(podman, scenarios, StopOptions{
		Images: *imagesFlag,
		DryRun: *dryRunFlag,
	})

}

func runStatus(arguments []string) error {

	flags := flag.NewFlagSet("status", flag.ContinueOnError)
	rootFlag := flags.String("root", "", "path to the e2e-tests directory")
	allFlag := flags.Bool("all", false, "show all scenarios")
	jsonFlag := flags.Bool("json", false, "print JSON")

	if err := flags.Parse(arguments); err != nil {
		return err
	}

	root, err := FindRoot(*rootFlag)

	if err != nil {
		return err
	}

	scenarios, err := loadSelectedScenarios(root, flags.Args(), *allFlag)

	if err != nil {
		return err
	}

	podman, err := NewPodman(false)

	if err != nil {
		return err
	}

	statuses, err := CollectStatuses(podman, scenarios)

	if err != nil {
		return err
	}

	if *jsonFlag == true {
		return PrintStatusesJSON(statuses)
	} else {
		PrintStatuses(statuses)
		return nil
	}

}

func runCheck(arguments []string) error {

	flags := flag.NewFlagSet("check", flag.ContinueOnError)
	rootFlag := flags.String("root", "", "path to the e2e-tests directory")
	allFlag := flags.Bool("all", false, "check all scenarios")
	jsonFlag := flags.Bool("json", false, "print JSON")

	if err := flags.Parse(arguments); err != nil {
		return err
	}

	root, err := FindRoot(*rootFlag)

	if err != nil {
		return err
	}

	scenarios, err := loadSelectedScenarios(root, flags.Args(), *allFlag)

	if err != nil {
		return err
	}

	podman, err := NewPodman(false)

	if err != nil {
		return err
	}

	return CheckScenarios(podman, scenarios, CheckOptions{JSON: *jsonFlag})

}

func loadSelectedScenarios(root string, names []string, selectAll bool) ([]*Scenario, error) {

	scenarios, err := DiscoverScenarios(root)

	if err == nil {
		return SelectScenarios(scenarios, names, selectAll)
	} else {
		return nil, err
	}

}

func usage() {

	fmt.Fprintln(os.Stderr, `Usage:
  harness <command> [options] [scenario ...]

Commands:
  list      List scenarios and their image tags
  build     Build or rebuild scenario images
  start     Start containers and wait for health
  stop      Stop and remove scenario pods
  status    Show pod/container state and health
  check     Actively verify the scenario vulnerabilities

Options:
  --root <dir>   Path to the e2e-tests directory (auto-detected)
  --all          Select all scenarios (also the default with no names)

Build options:
  --dry-run      Print podman commands without executing them

Start options:
  --refresh      Remove and recreate running scenario pods
  --dry-run      Print podman commands without executing them

Stop options:
  --images       Also remove harness-managed images
  --dry-run      Print podman commands without executing them

Status/check options:
  --json         Print machine-readable JSON

Examples:
  harness list
  harness build --all
  harness start --all
  harness start --refresh vulnerable-webapp
  harness status
  harness check vulnerable-webapp
  harness stop --all --images`)

}
