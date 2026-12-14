//go:build reviewedrecoveryexperiment && reviewediisobservation

package verifiedextraction

import "errors"

const (
	iisMediaSource            = "fa5bb7c94632d85caafa0fbdfd310c4de13b0e21"
	iisArchiveName            = "tokentimer-agent-0.21.0-rc.2-windows-amd64.tgz"
	iisSBOMName               = "tokentimer-agent-0.21.0-rc.2-windows-amd64.cdx.json"
	iisArchiveSHA256          = "9ac7761bac5b03cae029d7a96abb0df84a601d0f7078084b5d85c222c6a9dfc3"
	iisPublisherSHA256        = "aafb6fac969cb0dd4d6dbe0c3659726a1aade6a0f03b8de55034f82acdb8d0be"
	iisRuntimePublisherSHA256 = "0291c110bfd8fd8a2d048ca5cb39490fd718714b9cbfa3e1ff8b9cfb2d8521bc"
	iisInstallerSHA256        = "acd4badb9e0a2eb056ddf4ad1bf85e6b8341eb8b03dbdaa749e97cee5f68df93"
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
