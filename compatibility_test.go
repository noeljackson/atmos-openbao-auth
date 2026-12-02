package main

import (
	"os"
	"testing"

	"github.com/Masterminds/semver/v3"
	"gopkg.in/yaml.v3"
)

func TestManifestHostCompatibilityPreservesReleasedAPIFloor(t *testing.T) {
	raw, err := os.ReadFile("plugin.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Spec struct {
			Compatibility struct {
				Atmos string `yaml:"atmos"`
			} `yaml:"compatibility"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	// This is the parser used by Atmos's manifest compatibility check.
	constraint, err := semver.NewConstraint(manifest.Spec.Compatibility.Atmos)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name    string
		version string
		allowed bool
	}{
		{"older stable", "1.234.1", false},
		{"older nightly", "1.234.1-nightly.42729373777", false},
		{"before minimum nightly", "1.235.0-nightly.45519518476", false},
		{"before minimum candidate", "1.235.0-rc.1", false},
		{"minimum released host", "1.235.0", true},
		{"maintenance nightly", "1.235.1-nightly.46781872930", true},
		{"maintenance candidate", "1.235.1-rc.1", true},
		{"maintenance stable", "1.235.1", true},
		{"next candidate", "1.236.0-rc.1", true},
		{"next stable", "1.236.0", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			version, err := semver.NewVersion(test.version)
			if err != nil {
				t.Fatal(err)
			}
			if got := constraint.Check(version); got != test.allowed {
				t.Fatalf("host %s admitted=%t, want %t", test.version, got, test.allowed)
			}
		})
	}
}
