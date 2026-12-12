//go:build reviewedrecoveryexperiment && storequalificationcontrol

// The protected runner owns this process and its streams. Only one prepared
// service with an exact configuration and original observation run is accepted.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	store "tokentimer-verified-extraction"
)

type selection struct {
	Command          string `json:"serviceCommand"`
	PreparedOrigin   string `json:"preparedOrigin"`
	ObservationRunID string `json:"observationRunId"`
	ExpiresUnixMs    int64  `json:"expiresUnixMs"`
}

type request struct {
	Type         string                      `json:"type"`
	OriginalHost *store.StoreObservationHost `json:"originalHost,omitempty"`
}

type reply struct {
	Type             string                  `json:"type"`
	ObservationRunID string                  `json:"observationRunId,omitempty"`
	Snapshot         *store.StoreScmSnapshot `json:"snapshot,omitempty"`
	FileTime         string                  `json:"fileTime,omitempty"`
	Error            string                  `json:"error,omitempty"`
}

func readFrame(scanner *bufio.Scanner, into any) error {
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return err
		}
		return io.EOF
	}
	decoder := json.NewDecoder(bytes.NewReader(scanner.Bytes()))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fmt.Errorf("trailing SCM control data")
	}
	return nil
}

func run(input io.Reader, output io.Writer) (result error) {
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 4096), 16384)
	var selected selection
	if err := readFrame(scanner, &selected); err != nil {
		return err
	}
	now := time.Now()
	remaining := time.UnixMilli(selected.ExpiresUnixMs).Sub(now)
	if remaining <= 0 || remaining > 4*time.Hour {
		return fmt.Errorf("original Store SCM lease required")
	}
	lease, cancel := context.WithDeadline(context.Background(), now.Add(remaining))
	defer cancel()
	control, err := store.OpenStoreScmControl(selected.Command, selected.PreparedOrigin, selected.ObservationRunID)
	if err != nil {
		return err
	}
	defer control.Close()
	released := false
	defer func() {
		if released {
			return
		}
		cleanup, stop := context.WithTimeout(context.Background(), 30*time.Second)
		defer stop()
		if err := control.RestoreAfterFailure(cleanup, nil); err != nil {
			result = errors.Join(result, fmt.Errorf("prepared Store SCM restoration is unproven: %w", err))
		}
	}()
	encoder := json.NewEncoder(output)
	if err = encoder.Encode(reply{Type: "ready", ObservationRunID: selected.ObservationRunID}); err != nil {
		return err
	}
	type incoming struct {
		command request
		err     error
	}
	commands := make(chan incoming)
	go func() {
		for lease.Err() == nil {
			var frame incoming
			frame.err = readFrame(scanner, &frame.command)
			select {
			case commands <- frame:
			case <-lease.Done():
				return
			}
			if frame.err != nil {
				return
			}
		}
	}()
	for {
		var command request
		select {
		case <-lease.Done():
			return fmt.Errorf("original Store SCM lease expired")
		case frame := <-commands:
			if frame.err != nil {
				return frame.err
			}
			command = frame.command
		}
		if command.OriginalHost != nil && command.Type != "disable-after-loss" && command.Type != "restore" && command.Type != "retire" {
			return fmt.Errorf("unexpected SCM process identity")
		}
		if lease.Err() != nil && command.Type != "restore" && command.Type != "release" && command.Type != "read" {
			return fmt.Errorf("original Store SCM lease expired")
		}
		answer := reply{Type: command.Type}
		switch command.Type {
		case "read":
			var snapshot store.StoreScmSnapshot
			snapshot, err = control.Snapshot()
			answer.Snapshot = &snapshot
		case "start":
			ctx, done := context.WithTimeout(lease, 30*time.Second)
			err = control.EnableAndStart(ctx)
			done()
		case "filetime":
			var ticks uint64
			ticks, err = store.StoreQualificationFileTime()
			answer.FileTime = fmt.Sprintf("%016x", ticks)
		case "disable-after-loss":
			if command.OriginalHost == nil {
				return fmt.Errorf("original Store host required after loss")
			}
			err = control.DisableAfterLoss(*command.OriginalHost)
		case "restore":
			ctx, done := context.WithTimeout(context.Background(), 30*time.Second)
			err = control.RestoreAfterFailure(ctx, command.OriginalHost)
			done()
		case "retire":
			if command.OriginalHost == nil {
				return fmt.Errorf("original Store host required for retirement")
			}
			ctx, done := context.WithTimeout(lease, 5*time.Second)
			released, err = control.RetireAfterCalibration(ctx, *command.OriginalHost)
			done()
		case "retire-after-failure":
			ctx, done := context.WithTimeout(lease, 30*time.Second)
			released, err = control.RetireAfterFailure(ctx)
			done()
		case "release":
			err = control.RequireDisabledAndStopped()
			released = err == nil
		default:
			return fmt.Errorf("unexpected Store SCM command")
		}
		if err != nil {
			answer = reply{Type: command.Type, Error: err.Error()}
		}
		if writeErr := encoder.Encode(answer); writeErr != nil {
			return writeErr
		}
		if released {
			return err
		}
	}
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--store-installation-wire" {
		if err := runStoreInstallationWire(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "STORE_INSTALLATION_REFUSED")
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--cng-probe-wire" {
		if err := openMachineProbe(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "STORE_CNG_PROBE_REFUSED:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 1 {
		os.Exit(2)
	}
	if err := run(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "STORE_SCM_CONTROL_REFUSED:", err)
		os.Exit(1)
	}
}
