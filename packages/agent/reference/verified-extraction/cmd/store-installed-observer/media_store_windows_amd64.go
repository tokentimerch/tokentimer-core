//go:build reviewedrecoveryexperiment && !reviewediisobservation

package main

import observer "tokentimer-verified-extraction"

func armSelectedMedia(selected selection, candidate observer.Candidate) (*observer.StoreMediaWitness, error) {
	return observer.ArmStoreInstalledMedia(candidate, selected.ArchiveSHA256, selected.PreparedOrigin, selected.ObservationRun)
}
