//go:build reviewedrecoveryexperiment

// This witness holds the installed payload while the qualification driver
// controls the service.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"golang.org/x/sys/windows"
	observer "tokentimer-verified-extraction"
)

type selection struct {
	Archive             string              `json:"archive"`
	ArchiveSHA256       string              `json:"archiveSha256"`
	CMS                 string              `json:"cms"`
	SBOM                string              `json:"sbom"`
	SourceCommit        string              `json:"sourceCommit"`
	Version             string              `json:"version"`
	PublisherPin        string              `json:"publisherPin"`
	RuntimePublisherPin string              `json:"runtimePublisherPin"`
	InstallerSHA256     string              `json:"installerSha256"`
	PreparedOrigin      string              `json:"preparedOrigin"`
	ObservationRun      string              `json:"observationRunId"`
	Collector           *collectorSelection `json:"collector,omitempty"`
}

type collectorSelection struct {
	Binding      observer.StoreObservationBinding `json:"binding"`
	Baselines    map[string]string                `json:"sourceBaselines"`
	ReviewerPEM  string                           `json:"reviewerPublicKey"`
	ReviewerPin  string                           `json:"reviewerSpkiSha256"`
	PublisherPin string                           `json:"publisherLeafSha256"`
}

type command struct {
	Type         string `json:"type"`
	LossFileTime string `json:"lossFileTime,omitempty"`
}

func readFrame(scanner *bufio.Scanner, into any) error {
	if !scanner.Scan() {
		return fmt.Errorf("missing Store witness frame")
	}
	decoder := json.NewDecoder(bytes.NewReader(scanner.Bytes()))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fmt.Errorf("trailing Store witness frame data")
	}
	return nil
}

func openMedia(path string, limit int64) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil || !filepath.IsAbs(path) || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit {
		return nil, fmt.Errorf("bounded regular Store media required")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Size() != info.Size() {
		file.Close()
		return nil, fmt.Errorf("Store media changed before opening")
	}
	return file, nil
}

func readMedia(path string, limit int64) ([]byte, error) {
	file, err := openMedia(path, limit)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(data) == 0 || int64(len(data)) > limit {
		return nil, fmt.Errorf("Store media exceeds the approved size")
	}
	return data, nil
}

var fileTime = regexp.MustCompile(`^[0-7][a-f0-9]{15}$`)

func run(input io.Reader, output io.Writer) error {
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 4096), 16384)
	var selected selection
	if err := readFrame(scanner, &selected); err != nil {
		return err
	}
	archive, err := openMedia(selected.Archive, 128<<20)
	if err != nil {
		return err
	}
	defer archive.Close()
	cms, err := readMedia(selected.CMS, 8<<20)
	if err != nil {
		return err
	}
	sbom, err := readMedia(selected.SBOM, 16<<20)
	if err != nil {
		return err
	}
	witness, err := armSelectedMedia(selected, observer.Candidate{
		CMS: cms, SBOM: sbom, Archive: archive,
		ArchiveName: filepath.Base(selected.Archive), SBOMName: filepath.Base(selected.SBOM),
		PublisherPin: selected.PublisherPin, RuntimePublisherPin: selected.RuntimePublisherPin,
		InstallerSHA256: selected.InstallerSHA256, SourceCommit: selected.SourceCommit,
		Version: selected.Version, Architecture: "amd64",
	})
	if err != nil {
		return err
	}
	defer witness.Close()
	encoder := json.NewEncoder(output)
	if selected.Collector != nil {
		return serveCollector(scanner, encoder, witness, *selected.Collector)
	}
	if err = encoder.Encode(struct {
		Type           string `json:"type"`
		ArchiveSHA256  string `json:"archiveSha256"`
		ObservationRun string `json:"observationRunId"`
	}{"armed", selected.ArchiveSHA256, selected.ObservationRun}); err != nil {
		return err
	}
	var request command
	if err = readFrame(scanner, &request); err != nil || request != (command{Type: "bind"}) {
		return fmt.Errorf("Store witness bind required")
	}
	pair, err := witness.Bind()
	if err != nil {
		return err
	}
	if err = encoder.Encode(struct {
		Type string `json:"type"`
		observer.StoreMediaProcessPair
	}{"bound", pair}); err != nil {
		return err
	}
	request = command{}
	if err = readFrame(scanner, &request); err != nil {
		return err
	}
	if request == (command{Type: "hold-receipt"}) {
		user, tokenErr := windows.GetCurrentProcessToken().GetTokenUser()
		if os.Getenv("CERTOPS_ADCS_DISPOSABLE_LAB") != "1" || tokenErr != nil ||
			user.User.Sid == nil || !user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
			return fmt.Errorf("protected disposable Store receipt hold required")
		}
		if err = witness.HoldOriginalStoreReceipt(); err != nil {
			return err
		}
		for {
			if err = encoder.Encode(struct {
				Type string `json:"type"`
				observer.StoreMediaProcessPair
			}{"receipt-held", pair}); err != nil {
				return err
			}
			request = command{}
			if err = readFrame(scanner, &request); err != nil {
				return err
			}
			if request != (command{Type: "confirm-receipt-hold"}) {
				break
			}
			if err = witness.ConfirmOriginalStoreReceiptHold(); err != nil {
				return err
			}
		}
	}
	if request.Type != "await-exits" || !fileTime.MatchString(request.LossFileTime) {
		return fmt.Errorf("Store observation loss time required")
	}
	loss, err := strconv.ParseUint(request.LossFileTime, 16, 64)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	exits, err := witness.ReadStopped(ctx, loss)
	if err != nil {
		return err
	}
	if err = encoder.Encode(struct {
		Type string `json:"type"`
		observer.StoreMediaProcessExits
	}{"original-pair-exited", exits}); err != nil {
		return err
	}
	request = command{}
	if err = readFrame(scanner, &request); err != nil || request != (command{Type: "release"}) {
		return fmt.Errorf("Store witness release required after descendant readback")
	}
	return nil
}

func serveCollector(scanner *bufio.Scanner, output *json.Encoder, witness *observer.StoreMediaWitness, selected collectorSelection) error {
	key, err := observer.StoreReviewerKey([]byte(selected.ReviewerPEM), selected.ReviewerPin)
	if err != nil {
		return err
	}
	verifier, err := observer.NewStoreCheckpointVerifier(selected.Binding, key, selected.Baselines)
	if err != nil {
		return err
	}
	return witness.ServeStoreObservation(verifier, selected.PublisherPin, func() error {
		return output.Encode(struct {
			Type    string `json:"type"`
			Run     string `json:"observationRunId"`
			Capture string `json:"captureId"`
		}{"listening", selected.Binding.ObservationRunID, selected.Binding.CaptureID})
	}, func(ctx context.Context, host observer.StoreObservationHost, challenge [32]byte) ([]byte, []byte, error) {
		if err := output.Encode(struct {
			Type      string                           `json:"type"`
			Binding   observer.StoreObservationBinding `json:"binding"`
			Host      observer.StoreObservationHost    `json:"host"`
			Challenge string                           `json:"challenge"`
		}{"checkpoint", selected.Binding, host, hex.EncodeToString(challenge[:])}); err != nil {
			return nil, nil, err
		}
		type reply struct {
			Receipt   []byte `json:"receipt"`
			Signature []byte `json:"signature"`
			err       error
		}
		result := make(chan reply, 1)
		// After a deadline the pipe is closed and this process exits. Only one
		// read can be pending, including when the parent never sends a reply.
		go func() {
			var frame reply
			frame.err = readFrame(scanner, &frame)
			result <- frame
		}()
		select {
		case frame := <-result:
			return frame.Receipt, frame.Signature, frame.err
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
	})
}

func main() {
	if len(os.Args) != 1 || run(os.Stdin, os.Stdout) != nil {
		fmt.Fprintln(os.Stderr, "STORE_INSTALLED_MEDIA_WITNESS_REFUSED")
		os.Exit(1)
	}
}
