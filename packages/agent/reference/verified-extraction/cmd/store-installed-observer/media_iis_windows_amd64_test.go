//go:build reviewedrecoveryexperiment && reviewediisobservation

package main

import (
	"strings"
	"testing"

	observer "tokentimer-verified-extraction"
)

func TestSignedIISSelectionRequiresTheOriginalLiveCollector(t *testing.T) {
	archive := strings.Repeat("b", 64)
	run := strings.Repeat("a", 32)
	selected := selection{ArchiveSHA256: archive, ObservationRun: run}
	if err := requireIISObservationSelection(selected); err == nil {
		t.Fatal("a read-only witness was allowed in the separate IIS collector")
	}
	selected.Collector = &collectorSelection{Binding: observer.StoreObservationBinding{
		ArchiveSHA256: archive, ObservationRunID: run,
	}}
	if err := requireIISObservationSelection(selected); err != nil {
		t.Fatal(err)
	}
	selected.Collector.Binding.ObservationRunID = strings.Repeat("c", 32)
	if err := requireIISObservationSelection(selected); err == nil {
		t.Fatal("a different SCM run was allowed")
	}
	selected.Collector.Binding.ObservationRunID = run
	selected.Collector.Binding.ArchiveSHA256 = strings.Repeat("d", 64)
	if err := requireIISObservationSelection(selected); err == nil {
		t.Fatal("a different live archive was allowed")
	}
}
