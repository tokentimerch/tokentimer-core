//go:build windows && amd64 && reviewedrecoveryexperiment && !reviewediisobservation

package verifiedextraction

import "fmt"

const admittedProductStoreSource = "fa5bb7c94632d85caafa0fbdfd310c4de13b0e21"

// ArmStoreCollectorInstalledMedia accepts the reviewed product source alongside
// the historical Store checkpoint candidates without altering the separate IIS
// collector build.
func ArmStoreCollectorInstalledMedia(c Candidate, archiveSHA256, preparedOrigin, observationRunID string) (*StoreMediaWitness, error) {
	if c.SourceCommit == admittedProductStoreSource {
		if c.Architecture != "amd64" || !storeRunID.MatchString(observationRunID) {
			return nil, fmt.Errorf("reviewed Store checkpoint candidate required")
		}
		witness, err := armStoreInstalledMedia(c, archiveSHA256, preparedOrigin, observationRunID)
		if err == nil {
			witness.receiptHold = true
		}
		return witness, err
	}
	return ArmStoreInstalledMedia(c, archiveSHA256, preparedOrigin, observationRunID)
}
