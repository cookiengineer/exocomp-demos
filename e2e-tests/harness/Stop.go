package main

import "fmt"
import "time"

type StopOptions struct {
	Images bool
	DryRun bool
}

func StopScenarios(podman *Podman, scenarios []*Scenario, options StopOptions) error {

	for _, scenario := range scenarios {

		if err := StopScenario(podman, scenario, options); err != nil {
			return err
		}

	}

	return nil

}

func StopScenario(podman *Podman, scenario *Scenario, options StopOptions) error {

	podName := scenario.PodName()

	if options.DryRun == true {

		_, _ = podman.Run(2*time.Minute, "pod", "rm", "-f", podName)

		if options.Images == true {
			for _, container := range scenario.Containers {
				image := scenario.Image(container)
				if IsManagedImage(image) == true {
					_, _ = podman.Run(2*time.Minute, "image", "rm", "-f", image)
				}
			}
		}

		return nil

	}

	exists, err := podman.Exists("pod", podName)

	if err != nil {
		return err
	}

	if exists == true {

		if _, err := podman.Run(2*time.Minute, "pod", "rm", "-f", podName); err != nil {
			return err
		}

		fmt.Printf("%s: stopped and removed pod %s\n", scenario.Name, podName)

	} else {
		fmt.Printf("%s: not running\n", scenario.Name)
	}

	if options.Images == true {

		for _, container := range scenario.Containers {

			image := scenario.Image(container)

			if IsManagedImage(image) == false {
				continue
			}

			imageExists, err := podman.Exists("image", image)

			if err != nil {
				return err
			}

			if imageExists == true {

				if _, err := podman.Run(2*time.Minute, "image", "rm", "-f", image); err != nil {
					return err
				}

				fmt.Printf("%s: removed image %s\n", scenario.Name, image)

			}

		}

	}

	return nil

}
