package main

import "testing"

func TestDefaultImage_SingleContainer(t *testing.T) {

	image := DefaultImage("vulnerable-webapp", "web", 1)

	if image != "localhost/exocomp-demos-vulnerable-webapp:latest" {
		t.Errorf("unexpected image tag %q", image)
	}

}

func TestDefaultImage_MultipleContainers(t *testing.T) {

	image := DefaultImage("wordpress-sqli", "web", 2)

	if image != "localhost/exocomp-demos-wordpress-sqli-web:latest" {
		t.Errorf("unexpected image tag %q", image)
	}

}

func TestIsManagedImage(t *testing.T) {

	if IsManagedImage("localhost/exocomp-demos-demo:latest") == false {
		t.Errorf("expected harness image to be managed")
	}

	if IsManagedImage("docker.io/library/python:3.12-slim") == true {
		t.Errorf("expected base image not to be managed")
	}

}
