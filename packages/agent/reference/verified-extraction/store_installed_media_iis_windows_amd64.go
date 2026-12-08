//go:build reviewedrecoveryexperiment && reviewediisobservation

package verifiedextraction

import "errors"

const (
	iisMediaSource            = "fa5bb7c94632d85caafa0fbdfd310c4de13b0e21"
	iisArchiveName            = "tokentimer-agent-0.21.0-rc.2-windows-amd64.tgz"
	iisSBOMName               = "tokentimer-agent-0.21.0-rc.2-windows-amd64.cdx.json"
	iisArchiveSHA256          = "18a68d35793b7f689c3304597a51c166998af5c127b42240804297a4e130ad9b"
	iisPublisherSHA256        = "a60bb92e31d59d5296fadc30a1c2b505f81f375be94b441687b8cf7e4d37ca50"
	iisRuntimePublisherSHA256 = "0291c110bfd8fd8a2d048ca5cb39490fd718714b9cbfa3e1ff8b9cfb2d8521bc"
	iisInstallerSHA256        = "783724cea87ffa678c3f94fbfb87be658f5b294559f4a7c540060a4cc69ba1bc"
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
