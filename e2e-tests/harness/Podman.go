package main

import "bytes"
import "context"
import "fmt"
import "io"
import "os"
import "os/exec"
import "strconv"
import "strings"
import "time"

type Podman struct {
	Binary string
	DryRun bool
	Out    io.Writer
	Err    io.Writer
}

func NewPodman(dryRun bool) (*Podman, error) {

	binary := strings.TrimSpace(os.Getenv("EXOCOMP_PODMAN"))

	if binary == "" {

		path, err := exec.LookPath("podman")

		if err == nil {
			binary = path
		} else {
			return nil, fmt.Errorf("harness.NewPodman: podman not found; install podman or set EXOCOMP_PODMAN: %w", err)
		}

	}

	return &Podman{
		Binary: binary,
		DryRun: dryRun,
		Out:    os.Stdout,
		Err:    os.Stderr,
	}, nil

}

func (podman *Podman) Run(timeout time.Duration, arguments ...string) (string, error) {

	if podman.DryRun == true {
		fmt.Fprintln(podman.Out, formatCommand(podman.Binary, arguments))
		return "", nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	command := exec.CommandContext(ctx, podman.Binary, arguments...)

	var stdout bytes.Buffer
	var stderr bytes.Buffer

	command.Stdout = &stdout
	command.Stderr = &stderr

	err := command.Run()

	output := strings.TrimSpace(stdout.String())

	if err == nil {

		return output, nil

	} else if ctx.Err() == context.DeadlineExceeded {

		return output, fmt.Errorf("podman %s: timed out after %s", strings.Join(arguments, " "), timeout)

	} else {

		details := strings.TrimSpace(stderr.String())

		if details == "" {
			details = output
		}

		if details == "" {
			return output, fmt.Errorf("podman %s: %w", strings.Join(arguments, " "), err)
		}

		return output, fmt.Errorf("podman %s: %s", strings.Join(arguments, " "), details)

	}

}

func (podman *Podman) Stream(timeout time.Duration, arguments ...string) error {

	if podman.DryRun == true {
		fmt.Fprintln(podman.Out, formatCommand(podman.Binary, arguments))
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	command := exec.CommandContext(ctx, podman.Binary, arguments...)

	command.Stdout = podman.Out
	command.Stderr = podman.Err

	err := command.Run()

	if err == nil {
		return nil
	} else if ctx.Err() == context.DeadlineExceeded {
		return fmt.Errorf("podman %s: timed out after %s", strings.Join(arguments, " "), timeout)
	} else {
		return fmt.Errorf("podman %s: %w", strings.Join(arguments, " "), err)
	}

}

func (podman *Podman) Exists(kind string, name string) (bool, error) {

	if podman.DryRun == true {
		fmt.Fprintln(podman.Out, formatCommand(podman.Binary, []string{kind, "exists", name}))
		return false, nil
	}

	command := exec.Command(podman.Binary, kind, "exists", name)
	err := command.Run()

	if err == nil {

		return true, nil

	} else if exitError, ok := err.(*exec.ExitError); ok == true && exitError.ExitCode() == 1 {
		return false, nil
	} else {
		return false, fmt.Errorf("podman %s exists %s: %w", kind, name, err)
	}

}

func (podman *Podman) PodState(name string) (string, error) {

	output, err := podman.Run(30*time.Second, "pod", "inspect", "--format", "{{.State}}", name)

	if err == nil {
		return strings.ToLower(strings.TrimSpace(output)), nil
	} else {
		return "", err
	}

}

func (podman *Podman) ContainerState(name string) (string, error) {

	output, err := podman.Run(30*time.Second, "inspect", "--format", "{{.State.Status}}", name)

	if err == nil {
		return strings.ToLower(strings.TrimSpace(output)), nil
	} else {
		return "", err
	}

}

func formatCommand(binary string, arguments []string) string {

	parts := make([]string, 0, len(arguments)+1)
	parts = append(parts, binary)

	for _, argument := range arguments {

		if strings.ContainsAny(argument, " \t\n\"'") == true {
			parts = append(parts, strconv.Quote(argument))
		} else {
			parts = append(parts, argument)
		}

	}

	return strings.Join(parts, " ")

}
