//go:build windows

package verifiedextraction

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func (s *StoreFreshPreparationSlot) publishStoreSCMLocked(ctx context.Context, stage *heldStoreStage,
	checkLease func() error, accept func() error) (committed, settled bool, err error) {
	trust := stage.receipt.PublicationTrust
	if err := checkStorePublicationTrust(trust); err != nil {
		return false, true, err
	}
	options := strings.Fields(trust.NodeArguments)
	command, err := disabledStoreServiceCommand(filepath.Join(s.parent, freshStoreService), stage, options...)
	if err != nil {
		return false, true, err
	}
	environment := []string{
		"TOKENTIMER_AGENT_HOST_OBSERVATION_RUN=" + stage.receipt.ObservationRunID,
		"TOKENTIMER_AGENT_CONFIG_DIR=" + filepath.Join(stage.root, "state"),
	}
	if trust.HasMachineSystemCA {
		environment = append(environment, "NODE_USE_SYSTEM_CA="+trust.MachineSystemCA)
	}
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT|windows.SC_MANAGER_CREATE_SERVICE)
	if err != nil {
		return false, true, err
	}
	defer windows.CloseServiceHandle(manager)
	return runStoreSCMPublication(ctx, s.recheckServiceAbsenceLocked, checkLease, func() (ownedStoreService, error) {
		return createDisabledStoreService(manager, command)
	}, func() error {
		return writeStorePublicationEnvironment(environment)
	}, func() error {
		if err := checkStorePublicationTrust(trust); err != nil {
			return err
		}
		return verifyStorePublicationEnvironment(environment)
	}, accept)
}

// The owner waits for synchronous CreateService even on lease withdrawal.
// Only its returned handle can be used to undo that exact generation.
func runStoreSCMPublication(ctx context.Context, absent func(context.Context) error, checkLease func() error,
	create func() (ownedStoreService, error), bind, verifyBinding, accept func() error) (committed, settled bool, err error) {
	if err := absent(ctx); err != nil {
		return false, true, err
	}
	if err := checkLease(); err != nil {
		return false, true, err
	}
	original, err := create()
	if original == nil {
		return false, false, errors.Join(err, errors.New("Store publication returned no original service handle"))
	}
	if verifyErr := original.verifyDisabled(); verifyErr != nil {
		return false, false, errors.Join(err, verifyErr, original.close())
	}
	for _, step := range []func() error{
		checkLease, bind, verifyBinding,
		checkLease, accept, checkLease, original.verifyDisabled, verifyBinding, checkLease,
	} {
		if err != nil {
			break
		}
		err = step()
	}
	if err == nil {
		// The admitted peer accepted the exact disabled configuration. Fail
		// closed on a close error and preserve the committed tree.
		return true, true, original.close()
	}
	rollback := settleStoreSCMRollback(original, absent)
	return false, rollback == nil, errors.Join(err, rollback)
}

func checkStorePublicationTrust(trust storePublicationTrust) error {
	if !trust.Recorded || (!trust.HasMachineOptions && trust.MachineOptions != "") ||
		(!trust.HasMachineSystemCA && trust.MachineSystemCA != "") {
		return errors.New("the original staged Store trust snapshot is unavailable")
	}
	switch trust.MachineSystemCA {
	case "", "0", "1":
	default:
		return errors.New("the staged Store system CA option is outside the supported values")
	}
	var base, system bool
	for _, option := range strings.Fields(trust.NodeArguments) {
		switch option {
		case "--use-bundled-ca", "--use-openssl-ca":
			if base {
				return errors.New("multiple staged Store base CA options")
			}
			base = true
		case "--use-system-ca", "--no-use-system-ca":
			if system {
				return errors.New("multiple staged Store system CA options")
			}
			system = true
		default:
			return errors.New("unreviewed staged Store Node arguments")
		}
	}
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`, registry.QUERY_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	for _, expected := range []struct {
		name, value string
		present     bool
	}{{"NODE_OPTIONS", trust.MachineOptions, trust.HasMachineOptions}, {"NODE_USE_SYSTEM_CA", trust.MachineSystemCA, trust.HasMachineSystemCA}} {
		value, kind, err := key.GetStringValue(expected.name)
		if errors.Is(err, registry.ErrNotExist) && !expected.present {
			continue
		}
		if err == nil && kind == registry.EXPAND_SZ {
			value, err = registry.ExpandString(value)
		}
		if err != nil || !expected.present || value != expected.value {
			return fmt.Errorf("machine %s changed since original Store staging", expected.name)
		}
	}
	return nil
}

const storePublicationServiceKey = `SYSTEM\CurrentControlSet\Services\` + freshStoreService

func writeStorePublicationEnvironment(expected []string) error {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, storePublicationServiceKey, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	if _, _, err := key.GetStringsValue("Environment"); !errors.Is(err, registry.ErrNotExist) {
		return errors.New("the original Store publication service already has an environment or it could not be read")
	}
	return key.SetStringsValue("Environment", expected)
}

func verifyStorePublicationEnvironment(expected []string) error {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, storePublicationServiceKey, registry.QUERY_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	observed, kind, err := key.GetStringsValue("Environment")
	if err != nil || kind != registry.MULTI_SZ || !slices.Equal(observed, expected) {
		return errors.New("the original disabled Store service environment differs from the approved stage")
	}
	return nil
}
