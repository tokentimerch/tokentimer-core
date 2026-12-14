//go:build windows && amd64

package verifiedextraction

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/windows"
	"tokentimer-verified-extraction/bootstraplock"
)

// StorePublicationTreeReference identifies the native NTFS tree and original
// private intent pair. Future owners must reopen and reverify these identities.
type StorePublicationTreeReference struct {
	ActivePath     string             `json:"activePath"`
	RootIdentity   string             `json:"rootIdentity"`
	AppIdentity    string             `json:"appIdentity"`
	ServiceCommand string             `json:"serviceCommand"`
	Markers        []QuarantineRecord `json:"markers"`
}

type storePublicationParentReadback struct {
	args []string
	tree *StorePublicationTreeReference
}

func (r *storePublicationParentReadback) read(ctx context.Context, frame StorePublicationFrame) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	parent, err := nativeProgramFiles()
	if err != nil {
		return err
	}
	// The launcher owns the install mutex during preparation. This native
	// reader uses the existing guarded handle reads without reacquiring it.
	intents, err := readStorePublicationIntents(parent)
	if err != nil {
		return err
	}
	pair, err := summarizeQuarantinePair(intents)
	if err != nil {
		return err
	}
	for _, intent := range intents {
		if intent.Transaction != frame.Transaction || intent.ArchiveSHA256 != frame.ArchiveSHA256 || intent.PreviousSCMSHA256 != frame.PreviousSCMSHA256 {
			return errors.New("the original protected Store markers differ from the publication frame")
		}
	}
	if !slices.ContainsFunc(pair, func(marker QuarantineRecord) bool { return marker.StageName == frame.ScratchStageName }) {
		return errors.New("the original scratch stage is not in the protected Store marker pair")
	}
	absent, err := digestSCMValue(struct{ Absent bool }{true})
	if err != nil || frame.PreviousSCMSHA256 != absent {
		return errors.New("the original Store SCM baseline was not fresh")
	}
	if r.tree != nil && !slices.Equal(r.tree.Markers, pair) {
		return errors.New("the protected Store marker identities changed")
	}
	if frame.Type == "restored" {
		return r.readRestored(ctx, frame, parent, pair)
	}
	root := filepath.Join(parent, freshStoreService)
	stage, err := readStorePublicationParentStage(root, frame, r.args)
	if err != nil {
		return err
	}
	command, err := readStorePublicationParentService(root, r.args[1], stage)
	if err != nil {
		return err
	}
	r.tree = &StorePublicationTreeReference{ActivePath: root, RootIdentity: stage.RootIdentity,
		AppIdentity: stage.AppIdentity, ServiceCommand: command, Markers: pair}
	return ctx.Err()
}

func readStorePublicationIntents(parent string) ([]ExecutionIntent, error) {
	return readQuarantinePairWithPolicy(parent, storePublicationAncestorPolicy(), storePublicationStagePolicy())
}

func storePublicationAncestorPolicy() bootstraplock.Policy {
	ancestors := map[string]bool{"S-1-5-18": true, "S-1-5-32-544": true, "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": true}
	return bootstraplock.Policy{Owners: ancestors, Writers: ancestors}
}

func storePublicationStagePolicy() bootstraplock.Policy {
	trusted := map[string]bool{"S-1-5-18": true, "S-1-5-32-544": true}
	return bootstraplock.Policy{Owners: trusted, Writers: trusted}
}

func (r *storePublicationParentReadback) readRestored(ctx context.Context, frame StorePublicationFrame, parent string, pair []QuarantineRecord) error {
	slot, err := HoldStoreFreshPreparationSlot(ctx)
	if err != nil {
		return err
	}
	defer slot.Close()
	observed := 0
	for _, marker := range pair {
		root := filepath.Join(parent, marker.StageName, storeObservationStageName)
		if _, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		restored, err := readStorePublicationParentStage(root, frame, r.args)
		if err != nil {
			return err
		}
		if r.tree != nil && restored.AppIdentity != r.tree.AppIdentity {
			return errors.New("the restored Store application differs from its prepared identity")
		}
		if marker.StageName != frame.ScratchStageName {
			return errors.New("the original Store tree moved to another private stage")
		}
		observed++
	}
	if observed != 1 {
		return errors.New("the original Store tree was not restored under exactly one held stage")
	}
	return slot.RecheckAbsence(ctx)
}

func readStorePublicationParentStage(root string, frame StorePublicationFrame, args []string) (storeObservationStageReceipt, error) {
	var stage storeObservationStageReceipt
	if _, err := readStoreStageJSON(filepath.Join(root, "receipt.json"), &stage); err != nil {
		return stage, err
	}
	if stage.SchemaVersion != 1 || stage.ObservationRunID != frame.ObservationRunID || stage.Transaction != frame.Transaction ||
		stage.ArchiveSHA256 != frame.ArchiveSHA256 || stage.RootIdentity != frame.RootIdentity ||
		stage.ConfigSHA256 != frame.ConfigSHA256 || !digest.MatchString(stage.PackageFingerprint) {
		return stage, errors.New("the original Store publication tree receipt changed")
	}
	for _, expected := range []struct{ path, id string }{{root, stage.RootIdentity}, {filepath.Join(root, "app"), stage.AppIdentity}} {
		actual, err := storeStageDirectoryIdentity(expected.path)
		if err != nil || actual != expected.id {
			return stage, errors.New("the native Store publication tree identity changed")
		}
	}
	var config storeObservationStageConfig
	raw, err := readStoreStageJSON(filepath.Join(root, "state", "config.json"), &config)
	if err != nil {
		return stage, err
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != frame.ConfigSHA256 ||
		config.ServerURL != args[1] || config.WorkspaceID != args[3] ||
		!config.ObservedRevocation.Enabled || config.ObservedRevocation.AllowedOrigins == nil || len(config.ObservedRevocation.AllowedOrigins) != 0 {
		return stage, errors.New("the native Store publication configuration changed")
	}
	return stage, nil
}

func readStorePublicationParentService(root, origin string, stage storeObservationStageReceipt) (string, error) {
	trust := stage.PublicationTrust
	if err := checkStorePublicationTrust(trust); err != nil {
		return "", err
	}
	app := filepath.Join(root, "app")
	command := storePublicationServiceCommand(filepath.Join(app, "bin", "tokentimer-agent-host-amd64.exe"), origin,
		filepath.Join(app, "runtime", "amd64", "node.exe"), filepath.Join(app, "bin", "tokentimer-agent.js"), strings.Fields(trust.NodeArguments))
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return "", err
	}
	defer windows.CloseServiceHandle(manager)
	handle, err := windows.OpenService(manager, windows.StringToUTF16Ptr(freshStoreService), windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return "", err
	}
	service := nativeOwnedStoreService{handle: handle, command: command}
	env := []string{"TOKENTIMER_AGENT_HOST_OBSERVATION_RUN=" + stage.ObservationRunID,
		"TOKENTIMER_AGENT_CONFIG_DIR=" + filepath.Join(root, "state")}
	if trust.HasMachineSystemCA {
		env = append(env, "NODE_USE_SYSTEM_CA="+trust.MachineSystemCA)
	}
	// Close the parent query handle before accepting or allowing compensation.
	return command, errors.Join(service.verifyDisabled(), verifyStorePublicationEnvironment(env), service.close())
}
