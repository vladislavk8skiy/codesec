package config

import (
	"reflect"
	"testing"
)

func TestScannersDefault(t *testing.T) {
	t.Setenv("SCANNERS", "")
	got := Load().Scanners
	want := []string{"clang", "semgrep", "gitleaks"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Scanners по умолчанию = %v, ожидалось %v", got, want)
	}
}

func TestScannersFromEnv(t *testing.T) {
	t.Setenv("SCANNERS", " semgrep , clang,, ")
	got := Load().Scanners
	want := []string{"semgrep", "clang"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Scanners = %v, ожидалось %v", got, want)
	}
}
