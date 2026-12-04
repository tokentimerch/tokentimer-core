//go:build reviewedrecoveryexperiment && reviewediisobservation

package verifiedextraction

import "errors"

const (
	iisMediaSource            = "da11f446a1df11e8ce7903f5041f056120bce6b7"
	iisArchiveName            = "tokentimer-agent-0.21.0-rc.2-windows-amd64.tgz"
	iisSBOMName               = "tokentimer-agent-0.21.0-rc.2-windows-amd64.cdx.json"
	iisArchiveSHA256          = "5d52206372b09e083c393471e481ec9d2c5c9fb1d4a81d2ae9573d68fdb4c964"
	iisPublisherSHA256        = "108dfe580a6ed95aa48f9d3e41cf3a1ff9cca596084cb81dfb4882a810e4f024"
	iisRuntimePublisherSHA256 = "0291c110bfd8fd8a2d048ca5cb39490fd718714b9cbfa3e1ff8b9cfb2d8521bc"
	iisInstallerSHA256        = "03856105b6ac002953985a8e1e17f2cfaef4c4cb71b6269f30c7fc26e28fe06f"
	iisPrivateOrigin          = "https://10.64.0.6"
)

func requireSignedIISMedia(c Candidate, archiveSHA256, preparedOrigin, observationRunID string) error {
	if c.SourceCommit != iisMediaSource || c.Architecture != "amd64" || c.Version != "0.21.0-rc.2" ||
		c.ArchiveName != iisArchiveName || c.SBOMName != iisSBOMName || archiveSHA256 != iisArchiveSHA256 ||
		c.PublisherPin != iisPublisherSHA256 || c.RuntimePublisherPin != iisRuntimePublisherSHA256 ||
		c.InstallerSHA256 != iisInstallerSHA256 || preparedOrigin != iisPrivateOrigin || !storeRunID.MatchString(observationRunID) {
		return errors.New("reviewed signed IIS checkpoint media required")
	}
	return nil
}

// ArmSignedIISInstalledMedia only serves the separate reviewed IIS collector
// build and applies the same media, file lifetime and SCM checks as Store.
func ArmSignedIISInstalledMedia(c Candidate, archiveSHA256, preparedOrigin, observationRunID string) (*StoreMediaWitness, error) {
	if err := requireSignedIISMedia(c, archiveSHA256, preparedOrigin, observationRunID); err != nil {
		return nil, err
	}
	return armStoreInstalledMedia(c, archiveSHA256, preparedOrigin, observationRunID)
}
