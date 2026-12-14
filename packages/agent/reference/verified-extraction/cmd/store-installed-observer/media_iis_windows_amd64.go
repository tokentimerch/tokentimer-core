//go:build reviewedrecoveryexperiment && reviewediisobservation

package main

import (
	"errors"

	observer "tokentimer-verified-extraction"
)

func requireIISObservationSelection(selected selection) error {
	if selected.Collector == nil || selected.Collector.Binding.ArchiveSHA256 != selected.ArchiveSHA256 ||
		selected.Collector.Binding.ObservationRunID != selected.ObservationRun {
		return errors.New("original IIS runtime collector binding required")
	}
	return nil
}

func armSelectedMedia(selected selection, candidate observer.Candidate) (*observer.StoreMediaWitness, error) {
	if err := requireIISObservationSelection(selected); err != nil {
		return nil, err
	}
	return observer.ArmSignedIISInstalledMedia(candidate, selected.ArchiveSHA256, selected.PreparedOrigin, selected.ObservationRun)
}
