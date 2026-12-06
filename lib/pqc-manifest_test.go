package manifest_test

import (
	"reflect"
	"testing"

	"npd/manifest"
)

func classes() []manifest.Class {
	return []manifest.Class{
		{Defect: "tls-key-exchange", Observation: manifest.Measured},
		{Defect: "certificate-signature", Observation: manifest.Measured},
		{Defect: "service-certificate", Observation: manifest.NotObserved},
	}
}

func TestSilenceIsNotEvidence(t *testing.T) {
	passed := map[string]bool{"tls-key-exchange": true}
	got := manifest.Unconfirmed(classes(), passed)
	want := []string{"certificate-signature", "service-certificate"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Unconfirmed = %v, want %v", got, want)
	}
	if manifest.Complete(classes(), passed) {
		t.Fatal("a run that skipped a measured class must not be complete")
	}
}

func TestEverythingPassed(t *testing.T) {
	passed := map[string]bool{"tls-key-exchange": true, "certificate-signature": true}
	got := manifest.Unconfirmed(classes(), passed)
	if !reflect.DeepEqual(got, []string{"service-certificate"}) {
		t.Fatalf("Unconfirmed = %v", got)
	}
}

func TestStatedCountsOnlyWhenPassed(t *testing.T) {
	cs := []manifest.Class{{Defect: "advisory-baseline", Observation: manifest.Stated}}
	if !manifest.Complete(cs, map[string]bool{"advisory-baseline": true}) {
		t.Fatal("a stated class that passed should close")
	}
	if manifest.Complete(cs, map[string]bool{"advisory-baseline": false}) {
		t.Fatal("a stale baseline must not close")
	}
}
