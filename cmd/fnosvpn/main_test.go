package main

import "testing"

func TestVersionString(t *testing.T) {
	got := versionString()
	if got == "" {
		t.Fatal("version string must not be empty")
	}
	if got != "dev" && len(got) < 5 {
		t.Fatalf("unexpected version string %q", got)
	}
}
