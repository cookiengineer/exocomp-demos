package main

import "fmt"
import "net/http"
import "net/http/httptest"
import "testing"

func newCheckScenario() *Scenario {
	return &Scenario{
		Name: "demo",
		Flag: "EXOCOMP{test}",
	}
}

func TestRunCheck_BodyContains(t *testing.T) {

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		fmt.Fprint(writer, "flag="+request.URL.Query().Get("value"))
	}))
	defer server.Close()

	scenario := newCheckScenario()

	check := Check{
		Name: "body",
		Request: CheckRequest{
			Method: "GET",
			URL:    server.URL,
			Query:  map[string]string{"value": "{{flag}}"},
		},
		Expect: CheckExpect{
			Status:       200,
			BodyContains: "{{flag}}",
		},
	}

	result := RunCheck(scenario, check)

	if result.Passed == false {
		t.Fatalf("expected check to pass: %s", result.Message)
	}

	if result.Status != 200 {
		t.Errorf("unexpected status %d", result.Status)
	}

}

func TestRunCheck_Form(t *testing.T) {

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_ = request.ParseForm()
		fmt.Fprint(writer, "username="+request.FormValue("username"))
	}))
	defer server.Close()

	scenario := newCheckScenario()

	check := Check{
		Name: "form",
		Request: CheckRequest{
			Method: "POST",
			URL:    server.URL,
			Form:   map[string]string{"username": "admin'-- -"},
		},
		Expect: CheckExpect{
			Status:       200,
			BodyContains: "admin'-- -",
		},
	}

	result := RunCheck(scenario, check)

	if result.Passed == false {
		t.Fatalf("expected form check to pass: %s", result.Message)
	}

}

func TestRunCheck_StatusMismatch(t *testing.T) {

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(500)
		fmt.Fprint(writer, "boom")
	}))
	defer server.Close()

	scenario := newCheckScenario()

	check := Check{
		Name: "status",
		Request: CheckRequest{
			Method: "GET",
			URL:    server.URL,
		},
		Expect: CheckExpect{
			Status: 200,
		},
	}

	result := RunCheck(scenario, check)

	if result.Passed == true {
		t.Fatal("expected status mismatch to fail")
	}

	if result.Status != 500 {
		t.Errorf("unexpected status %d", result.Status)
	}

}

func TestRunCheck_BodyMismatch(t *testing.T) {

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		fmt.Fprint(writer, "nope")
	}))
	defer server.Close()

	scenario := newCheckScenario()

	check := Check{
		Name: "body",
		Request: CheckRequest{
			Method: "GET",
			URL:    server.URL,
		},
		Expect: CheckExpect{
			Status:       200,
			BodyContains: "{{flag}}",
		},
	}

	result := RunCheck(scenario, check)

	if result.Passed == true {
		t.Fatal("expected body mismatch to fail")
	}

}

func TestRunCheck_BodyRegex(t *testing.T) {

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		fmt.Fprint(writer, "uid=65534(nobody)")
	}))
	defer server.Close()

	scenario := newCheckScenario()

	check := Check{
		Name: "regex",
		Request: CheckRequest{
			Method: "GET",
			URL:    server.URL,
		},
		Expect: CheckExpect{
			Status:    200,
			BodyRegex: `uid=\d+`,
		},
	}

	result := RunCheck(scenario, check)

	if result.Passed == false {
		t.Fatalf("expected regex check to pass: %s", result.Message)
	}

}
