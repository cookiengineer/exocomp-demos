package main

import "fmt"
import "io"
import "net/http"
import "time"

func WaitHealth(health *Health, dryRun bool) error {

	if dryRun == true {
		return nil
	}

	if health == nil {
		return nil
	}

	timeout := time.Duration(health.TimeoutSeconds) * time.Second

	if timeout <= 0 {
		timeout = 60 * time.Second
	}

	interval := time.Duration(health.IntervalSeconds) * time.Second

	if interval <= 0 {
		interval = time.Second
	}

	deadline := time.Now().Add(timeout)
	last := "no response"

	for {

		status, err := probeURL(health.URL, 5*time.Second)

		if err == nil {

			if status >= 200 && status < 400 {
				return nil
			}

			last = fmt.Sprintf("HTTP %d", status)

		} else {
			last = err.Error()
		}

		if time.Now().After(deadline) {
			return fmt.Errorf("harness.WaitHealth: %s did not become healthy within %s (last: %s)", health.URL, timeout, last)
		}

		time.Sleep(interval)

	}

}

func WaitContainerRunning(podman *Podman, name string, timeout time.Duration) error {

	deadline := time.Now().Add(timeout)
	last := "unknown"

	for {

		state, err := podman.ContainerState(name)

		if err == nil {

			last = state

			if state == "running" {
				return nil
			}

			if state == "exited" || state == "dead" {
				return fmt.Errorf("harness.WaitContainerRunning: container %s is %s", name, state)
			}

		} else {
			last = err.Error()
		}

		if time.Now().After(deadline) {
			return fmt.Errorf("harness.WaitContainerRunning: container %s did not start within %s (last: %s)", name, timeout, last)
		}

		time.Sleep(time.Second)

	}

}

func ProbeHealth(rawURL string, timeout time.Duration) string {

	status, err := probeURL(rawURL, timeout)

	if err == nil {

		if status >= 200 && status < 400 {
			return "ok"
		}

		return fmt.Sprintf("http-%d", status)

	} else {
		return "fail"
	}

}

func probeURL(rawURL string, timeout time.Duration) (int, error) {

	client := &http.Client{Timeout: timeout}

	response, err := client.Get(rawURL)

	if err == nil {

		defer response.Body.Close()
		_, _ = io.Copy(io.Discard, response.Body)

		return response.StatusCode, nil

	} else {
		return 0, err
	}

}
