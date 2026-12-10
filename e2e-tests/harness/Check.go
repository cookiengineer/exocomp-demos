package main

import "encoding/json"
import "fmt"
import "io"
import "net/http"
import "net/url"
import "os"
import "regexp"
import "strings"
import "time"

type CheckOptions struct {
	JSON bool
}

type CheckResult struct {
	Scenario string `json:"scenario"`
	Check    string `json:"check"`
	Passed   bool   `json:"passed"`
	Status   int    `json:"status,omitempty"`
	Message  string `json:"message"`
}

func CheckScenarios(podman *Podman, scenarios []*Scenario, options CheckOptions) error {

	results := make([]CheckResult, 0)
	failures := 0

	for _, scenario := range scenarios {

		if options.JSON == false {
			fmt.Printf("%s: checking\n", scenario.Name)
		} else {
			fmt.Fprintf(os.Stderr, "%s: checking\n", scenario.Name)
		}

		if err := ensureScenarioRunning(podman, scenario); err != nil {
			return err
		}

		for _, check := range scenario.Checks {

			result := RunCheck(scenario, check)
			results = append(results, result)

			if result.Passed == false {
				failures = failures + 1
			}

			if options.JSON == false {

				if result.Passed == true {
					fmt.Printf("  [PASS] %s: %s\n", check.Name, result.Message)
				} else {
					fmt.Printf("  [FAIL] %s: %s\n", check.Name, result.Message)
				}

			}

		}

	}

	if options.JSON == true {

		content, err := json.MarshalIndent(results, "", "  ")

		if err == nil {
			fmt.Println(string(content))
		} else {
			return fmt.Errorf("harness.CheckScenarios: cannot encode results: %w", err)
		}

	}

	if failures > 0 {
		return fmt.Errorf("harness.CheckScenarios: %d check(s) failed", failures)
	}

	return nil

}

func ensureScenarioRunning(podman *Podman, scenario *Scenario) error {

	exists, err := podman.Exists("pod", scenario.PodName())

	if err != nil {
		return err
	}

	if exists == false {
		return fmt.Errorf("harness.CheckScenarios: scenario %q is not running; run `harness start %s`", scenario.Name, scenario.Name)
	}

	state, err := podman.PodState(scenario.PodName())

	if err != nil {
		return err
	}

	if state != "running" {
		return fmt.Errorf("harness.CheckScenarios: scenario %q is %s; run `harness start %s --refresh`", scenario.Name, state, scenario.Name)
	}

	for _, container := range scenario.Containers {

		if container.Health != nil {

			if err := WaitHealth(container.Health, false); err != nil {
				return err
			}

		}

	}

	return nil

}

func RunCheck(scenario *Scenario, check Check) CheckResult {

	result := CheckResult{
		Scenario: scenario.Name,
		Check:    check.Name,
		Passed:   false,
	}

	request, err := buildCheckRequest(scenario, check)

	if err != nil {
		result.Message = err.Error()
		return result
	}

	client := &http.Client{Timeout: checkTimeout(check)}

	response, err := client.Do(request)

	if err == nil {

		defer response.Body.Close()

		body, err := io.ReadAll(io.LimitReader(response.Body, 4*1024*1024))

		if err == nil {

			result.Status = response.StatusCode

			if response.StatusCode != check.Expect.Status {

				result.Message = fmt.Sprintf("expected HTTP %d, got HTTP %d", check.Expect.Status, response.StatusCode)
				return result

			}

			bodyText := string(body)
			expectedBody := resolveFlag(scenario, check.Expect.BodyContains)

			if expectedBody != "" && strings.Contains(bodyText, expectedBody) == false {
				result.Message = fmt.Sprintf("body did not contain %q (body: %s)", expectedBody, bodySnippet(bodyText))
				return result
			}

			if check.Expect.BodyRegex != "" {

				expression := resolveFlag(scenario, check.Expect.BodyRegex)
				compiled, err := regexp.Compile(expression)

				if err == nil {

					if compiled.MatchString(bodyText) == false {
						result.Message = fmt.Sprintf("body did not match regex %q (body: %s)", expression, bodySnippet(bodyText))
						return result
					}

				} else {
					result.Message = fmt.Sprintf("invalid body regex %q: %s", expression, err.Error())
					return result
				}

			}

			result.Passed = true

			if expectedBody != "" {
				result.Message = fmt.Sprintf("HTTP %d, response contained %q", response.StatusCode, expectedBody)
			} else {
				result.Message = fmt.Sprintf("HTTP %d, response matched", response.StatusCode)
			}

			return result

		} else {
			result.Message = fmt.Sprintf("cannot read response body: %s", err.Error())
			return result
		}

	} else {
		result.Message = fmt.Sprintf("request failed: %s", err.Error())
		return result
	}

}

func buildCheckRequest(scenario *Scenario, check Check) (*http.Request, error) {

	method := strings.ToUpper(check.Request.Method)

	if method == "" {
		method = http.MethodGet
	}

	rawURL := resolveFlag(scenario, check.Request.URL)

	parsed, err := url.Parse(rawURL)

	if err == nil {

		if len(check.Request.Query) > 0 {

			query := parsed.Query()

			for key, value := range check.Request.Query {
				query.Set(key, resolveFlag(scenario, value))
			}

			parsed.RawQuery = query.Encode()

		}

		var body io.Reader
		contentType := ""

		if len(check.Request.Form) > 0 {

			form := url.Values{}

			for key, value := range check.Request.Form {
				form.Set(key, resolveFlag(scenario, value))
			}

			body = strings.NewReader(form.Encode())
			contentType = "application/x-www-form-urlencoded"

		} else if check.Request.Body != "" {
			body = strings.NewReader(resolveFlag(scenario, check.Request.Body))
			contentType = "text/plain; charset=utf-8"
		}

		request, err := http.NewRequest(method, parsed.String(), body)

		if err == nil {

			if contentType != "" {
				request.Header.Set("Content-Type", contentType)
			}

			for key, value := range check.Request.Headers {
				request.Header.Set(key, resolveFlag(scenario, value))
			}

			request.Header.Set("User-Agent", "exocomp-demos-harness/1.0")

			return request, nil

		} else {
			return nil, fmt.Errorf("harness.buildCheckRequest: cannot build request for %q: %w", check.Name, err)
		}

	} else {
		return nil, fmt.Errorf("harness.buildCheckRequest: invalid URL for %q: %w", check.Name, err)
	}

}

func checkTimeout(check Check) time.Duration {

	if check.Request.TimeoutSeconds <= 0 {
		return 10 * time.Second
	}

	return time.Duration(check.Request.TimeoutSeconds) * time.Second

}

func resolveFlag(scenario *Scenario, value string) string {
	return strings.ReplaceAll(value, "{{flag}}", scenario.Flag)
}

func bodySnippet(body string) string {

	body = strings.Join(strings.Fields(body), " ")

	if len(body) > 240 {
		body = body[:240] + "..."
	}

	return body

}
