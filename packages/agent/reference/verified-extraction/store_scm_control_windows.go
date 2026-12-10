//go:build windows && amd64 && reviewedrecoveryexperiment && storequalificationcontrol

package verifiedextraction

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// StoreScmControl holds one native service handle for the prepared Store
// installation. The protected runner owns this lifetime and allows Start only
// after the separately signed media witness and collector are armed.
type StoreScmControl struct {
	service                        *mgr.Service
	app, command, preparedOrigin   string
	runID                          string
	enableAttempted, startAccepted bool
	startedAt                      uint64
	host                           windows.Handle
	original                       StoreObservationHost
}

type StoreScmSnapshot struct {
	Name              string  `json:"name"`
	Account           string  `json:"account"`
	ServiceType       string  `json:"serviceType"`
	Command           string  `json:"command"`
	ObservationRunID  string  `json:"observationRunId"`
	AutomaticRecovery bool    `json:"automaticRecovery"`
	State             string  `json:"state"`
	StartType         string  `json:"startType"`
	PID               uint32  `json:"pid"`
	CreatedFileTime   *string `json:"createdFileTime"`
}

func OpenStoreScmControl(command, preparedOrigin, runID string) (*StoreScmControl, error) {
	token, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || token.User.Sid == nil || !token.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return nil, fmt.Errorf("the protected Store SCM operator must be LocalSystem")
	}
	if !storeRunID.MatchString(runID) || command == "" || preparedOrigin == "" {
		return nil, fmt.Errorf("exact prepared Store service identity required")
	}
	programFiles, err := nativeProgramFiles()
	if err != nil {
		return nil, err
	}
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, err
	}
	defer windows.CloseServiceHandle(scm)
	handle, err := windows.OpenService(scm, windows.StringToUTF16Ptr("TokenTimerAgent"),
		windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG|windows.SERVICE_CHANGE_CONFIG|windows.SERVICE_START|windows.SERVICE_STOP|windows.DELETE)
	if err != nil {
		return nil, err
	}
	control := &StoreScmControl{service: &mgr.Service{Name: "TokenTimerAgent", Handle: handle},
		app: filepath.Join(programFiles, "TokenTimerAgent", "app"), command: command, preparedOrigin: preparedOrigin, runID: runID}
	if err := control.RequireDisabledAndStopped(); err != nil {
		control.Close()
		return nil, err
	}
	return control, nil
}

func (c *StoreScmControl) read() (mgr.Config, svc.Status, error) {
	cfg, err := c.service.Config()
	if err != nil {
		return cfg, svc.Status{}, err
	}
	if cfg.BinaryPathName != c.command || !strings.EqualFold(cfg.ServiceStartName, "LocalSystem") {
		return cfg, svc.Status{}, fmt.Errorf("prepared Store service configuration changed")
	}
	if len(cfg.Dependencies) != 0 {
		return cfg, svc.Status{}, fmt.Errorf("the prepared Store service must have no service dependencies")
	}
	if err := verifyStoreServiceConfig(cfg, c.app, c.preparedOrigin); err != nil {
		return cfg, svc.Status{}, err
	}
	if err := checkStoreNoRecovery(c.service); err != nil {
		return cfg, svc.Status{}, err
	}
	if err := checkStoreRunBinding(c.runID); err != nil {
		return cfg, svc.Status{}, err
	}
	if cfg.StartType != windows.SERVICE_DISABLED && cfg.StartType != windows.SERVICE_DEMAND_START {
		return cfg, svc.Status{}, fmt.Errorf("unexpected prepared Store startup type")
	}
	status, err := c.service.Query()
	return cfg, status, err
}

func (c *StoreScmControl) RequireDisabledAndStopped() error {
	cfg, status, err := c.read()
	if err != nil {
		return err
	}
	if cfg.StartType != windows.SERVICE_DISABLED || status.State != svc.Stopped || status.ProcessId != 0 {
		return fmt.Errorf("the exact prepared Store service must be stopped and disabled")
	}
	if c.host != 0 {
		state, err := windows.WaitForSingleObject(c.host, 0)
		if err != nil || state != windows.WAIT_OBJECT_0 {
			return fmt.Errorf("original Store host has not exited")
		}
	}
	return nil
}

func StoreQualificationFileTime() (uint64, error) {
	if err := windows.LoadGetSystemTimePreciseAsFileTime(); err != nil {
		return 0, err
	}
	var fileTime windows.Filetime
	windows.GetSystemTimePreciseAsFileTime(&fileTime)
	return uint64(fileTime.HighDateTime)<<32 | uint64(fileTime.LowDateTime), nil
}

func (c *StoreScmControl) setStartType(startType uint32) error {
	return windows.ChangeServiceConfig(c.service.Handle, windows.SERVICE_NO_CHANGE, startType,
		windows.SERVICE_NO_CHANGE, nil, nil, nil, nil, nil, nil, nil)
}

func (c *StoreScmControl) bindRunning(status svc.Status) (StoreObservationHost, error) {
	if !c.startAccepted || status.State != svc.Running || status.ProcessId == 0 {
		return StoreObservationHost{}, fmt.Errorf("running Store service is not owned by this start")
	}
	if c.host != 0 && c.original.PID != status.ProcessId {
		return StoreObservationHost{}, fmt.Errorf("original Store host PID changed")
	}
	host := c.host
	if host == 0 {
		var err error
		host, err = openSystemProcess(status.ProcessId, filepath.Join(c.app, "bin", "tokentimer-agent-host-amd64.exe"))
		if err != nil {
			return StoreObservationHost{}, err
		}
		defer func() {
			if c.host != host {
				windows.CloseHandle(host)
			}
		}()
	}
	created, err := processCreationTime(host)
	state, waitErr := windows.WaitForSingleObject(host, 0)
	_, current, queryErr := c.read()
	if err != nil || created <= c.startedAt || waitErr != nil || state != uint32(windows.WAIT_TIMEOUT) ||
		queryErr != nil || current.State != svc.Running || current.ProcessId != status.ProcessId {
		return StoreObservationHost{}, fmt.Errorf("original Store host lifetime is unavailable or changed")
	}
	identity := StoreObservationHost{PID: status.ProcessId, CreatedTime: fmt.Sprintf("%016x", created)}
	if c.host != 0 && c.original != identity {
		return StoreObservationHost{}, fmt.Errorf("original Store host creation time changed")
	}
	c.host, c.original = host, identity
	return identity, nil
}

func (c *StoreScmControl) Snapshot() (StoreScmSnapshot, error) {
	cfg, status, err := c.read()
	if err != nil {
		return StoreScmSnapshot{}, err
	}
	result := StoreScmSnapshot{Name: "TokenTimerAgent", Account: "LocalSystem", ServiceType: "OwnProcess",
		Command: c.command, ObservationRunID: c.runID}
	switch cfg.StartType {
	case windows.SERVICE_DISABLED:
		result.StartType = "Disabled"
	case windows.SERVICE_DEMAND_START:
		result.StartType = "Manual"
	}
	switch status.State {
	case svc.Stopped:
		if status.ProcessId != 0 {
			return StoreScmSnapshot{}, fmt.Errorf("stopped Store service reported a process")
		}
		result.State = "Stopped"
	case svc.Running:
		host, err := c.bindRunning(status)
		if err != nil {
			return StoreScmSnapshot{}, err
		}
		result.State, result.PID, result.CreatedFileTime = "Running", host.PID, &host.CreatedTime
	default:
		return StoreScmSnapshot{}, fmt.Errorf("Store SCM state is unsettled")
	}
	return result, nil
}

func (c *StoreScmControl) EnableAndStart(ctx context.Context) error {
	if c.enableAttempted {
		return fmt.Errorf("Store service start authorization is single-use")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.RequireDisabledAndStopped(); err != nil {
		return err
	}
	c.enableAttempted = true
	if err := c.setStartType(windows.SERVICE_DEMAND_START); err != nil {
		return err
	}
	cfg, status, err := c.read()
	if err != nil || cfg.StartType != windows.SERVICE_DEMAND_START || status.State != svc.Stopped || status.ProcessId != 0 {
		return fmt.Errorf("owned Store service changed while enabling demand start")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	c.startedAt, err = StoreQualificationFileTime()
	if err != nil {
		return err
	}
	if err = c.service.Start(); err != nil {
		return err
	}
	c.startAccepted = true
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		cfg, status, err = c.read()
		if err != nil {
			return err
		}
		if cfg.StartType != windows.SERVICE_DEMAND_START {
			return fmt.Errorf("Store startup type changed while starting")
		}
		if status.State == svc.Running {
			_, err := c.bindRunning(status)
			return err
		}
		if status.State != svc.StartPending {
			return fmt.Errorf("the owned Store service failed to start")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (c *StoreScmControl) DisableAfterLoss(expected StoreObservationHost) error {
	if c.host == 0 || c.original != expected {
		return fmt.Errorf("observation loss belongs to another Store service lifetime")
	}
	cfg, status, err := c.read()
	if err != nil {
		return err
	}
	switch status.State {
	case svc.Running:
		if _, err := c.bindRunning(status); err != nil {
			return err
		}
	case svc.StopPending, svc.Stopped:
		// PID is not authoritative during either SCM state. The caller
		// still has to prove the original process exits and ETW drainage.
	default:
		return fmt.Errorf("the original Store service moved to an unexpected state after loss")
	}
	if cfg.StartType == windows.SERVICE_DISABLED {
		return nil
	}
	return c.setStartType(windows.SERVICE_DISABLED)
}

func (c *StoreScmControl) RestoreAfterFailure(ctx context.Context, expected *StoreObservationHost) error {
	if !c.enableAttempted {
		return c.RequireDisabledAndStopped()
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	stopRequested := false
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		cfg, status, err := c.read()
		if err != nil {
			return err
		}
		if status.State == svc.Running {
			host, err := c.bindRunning(status)
			if err != nil || (expected != nil && host != *expected) {
				return fmt.Errorf("refusing restoration of an unowned Store process")
			}
		}
		if cfg.StartType != windows.SERVICE_DISABLED {
			if err := c.setStartType(windows.SERVICE_DISABLED); err != nil {
				return err
			}
			continue
		}
		switch status.State {
		case svc.Stopped:
			return c.RequireDisabledAndStopped()
		case svc.Running:
			if !stopRequested {
				if _, err := c.service.Control(svc.Stop); err != nil {
					return err
				}
				stopRequested = true
			}
		case svc.StartPending, svc.StopPending:
		default:
			return fmt.Errorf("refusing restoration in an unowned SCM state")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// Retirement is separate from restoration. Only the original stopped service
// whose host was observed can be deleted. This operation cannot send Stop.
func (c *StoreScmControl) RetireAfterCalibration(ctx context.Context, expected StoreObservationHost) (bool, error) {
	if c.host == 0 || c.original != expected {
		return false, fmt.Errorf("Store retirement requires the original observed host")
	}
	return c.removeOwnedStoppedRegistration(ctx)
}

// The failure path may stop the original service. The caller keeps the
// calibration failed even when this compensation restores the reserved name.
func (c *StoreScmControl) RetireAfterFailure(ctx context.Context) (bool, error) {
	if err := c.RestoreAfterFailure(ctx, nil); err != nil {
		return false, err
	}
	return c.removeOwnedStoppedRegistration(ctx)
}

func (c *StoreScmControl) removeOwnedStoppedRegistration(ctx context.Context) (bool, error) {
	if err := c.RequireDisabledAndStopped(); err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := c.service.Delete(); err != nil {
		return false, err
	}
	// Once marked, the handle is consumed even if the independent namespace
	// read fails. Compensation must never target a later service of that name.
	service := c.service
	c.service = nil
	if err := service.Close(); err != nil {
		return true, err
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		_, err := readFreshStoreServicePublication(ctx)
		if err == nil {
			return true, nil
		}
		select {
		case <-ctx.Done():
			return true, errors.Join(ctx.Err(), err)
		case <-ticker.C:
		}
	}
}

func (c *StoreScmControl) Close() {
	if c.host != 0 {
		windows.CloseHandle(c.host)
		c.host = 0
	}
	if c.service != nil {
		c.service.Close()
		c.service = nil
	}
}
