//go:build windows

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const applianceLedgerCommand = "--appliance-ledger"
const applianceLedgerInitializeCommand = "--initialize-appliance-ledger"
const applianceLedgerRecordLimit = 2048
const applianceLedgerSDDL = "D:P(A;;KA;;;SY)(A;;KA;;;BA)"
const installedApplianceLedgerSDDL = "O:BAG:BA" + applianceLedgerSDDL
const applianceOpenLink = 8

var applianceLedgerUnavailable = errors.New("appliance ledger unavailable")
var applianceAdvapi = windows.NewLazySystemDLL("advapi32.dll")
var applianceRegCreate = applianceAdvapi.NewProc("RegCreateKeyExW")
var applianceRegFlush = applianceAdvapi.NewProc("RegFlushKey")
var applianceDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)
var applianceWorkspace = regexp.MustCompile(`(?i)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
var applianceJob = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)

type applianceLedgerRecord struct {
	Version              int    `json:"version"`
	WorkspaceID          string `json:"workspaceId"`
	AgentID              string `json:"agentId,omitempty"`
	JobID                string `json:"jobId,omitempty"`
	OwnerJobID           string `json:"ownerJobId,omitempty"`
	OwnerClaimID         string `json:"ownerClaimId"`
	OperationID          string `json:"operationId"`
	MutationDomainSHA256 string `json:"mutationDomainSha256"`
	PlanSHA256           string `json:"planSha256,omitempty"`
}

type applianceLedgerRequest struct {
	Command           string `json:"command"`
	Record            string `json:"record,omitempty"`
	Sequence          int    `json:"sequence,omitempty"`
	PreviousSHA256    string `json:"previousSha256,omitempty"`
	Checkpoint        string `json:"checkpoint,omitempty"`
	DestinationKind   string `json:"destinationKind,omitempty"`
	ApplianceSHA256   string `json:"applianceSha256,omitempty"`
	OriginSHA256      string `json:"originSha256,omitempty"`
	ObservationSHA256 string `json:"observationSha256,omitempty"`
	FingerprintSHA256 string `json:"fingerprintSha256,omitempty"`
}

func applianceRecordKey(contents []byte) (string, error) {
	var record applianceLedgerRecord
	if len(contents) > applianceLedgerRecordLimit || json.Unmarshal(contents, &record) != nil ||
		record.Version != 1 || !applianceWorkspace.MatchString(record.WorkspaceID) ||
		!applianceJob.MatchString(record.OwnerClaimID) || !applianceDigest.MatchString(record.OperationID) ||
		!applianceDigest.MatchString(record.MutationDomainSHA256) {
		return "", applianceLedgerUnavailable
	}
	normalized, err := json.Marshal(record)
	if err != nil || !bytes.Equal(append(normalized, '\n'), contents) {
		return "", applianceLedgerUnavailable
	}
	if applianceJob.MatchString(record.JobID) && record.OwnerJobID == "" && record.AgentID == "" && record.PlanSHA256 == "" {
		if record.WorkspaceID != strings.ToLower(record.WorkspaceID) {
			return "", applianceLedgerUnavailable
		}
		identity, _ := json.Marshal([2]string{record.WorkspaceID, record.MutationDomainSHA256})
		digest := sha256.Sum256(identity)
		return "Owner-" + hex.EncodeToString(digest[:]), nil
	}
	if record.JobID == "" && applianceJob.MatchString(record.OwnerJobID) && applianceJob.MatchString(record.AgentID) &&
		applianceDigest.MatchString(record.PlanSHA256) {
		return "Intent-" + record.OperationID, nil
	}
	return "", applianceLedgerUnavailable
}

func validateApplianceKey(key registry.Key, trusted map[string]bool, private bool) error {
	linkValue, _ := windows.UTF16PtrFromString("SymbolicLinkValue")
	var size uint32
	if err := windows.RegQueryValueEx(windows.Handle(key), linkValue, nil, nil, nil, &size); !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return applianceLedgerUnavailable
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(key), windows.SE_REGISTRY_KEY,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return applianceLedgerUnavailable
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.IsValid() || !trusted[owner.String()] {
		return applianceLedgerUnavailable
	}
	flags, _, err := sd.Control()
	if err != nil || private && flags&windows.SE_DACL_PROTECTED == 0 {
		return applianceLedgerUnavailable
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount == 0 {
		return applianceLedgerUnavailable
	}
	const writeMask = 0x500D0026 // write value/subkey/link, delete, write DACL/owner, generic write/all
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(dacl, index, &ace) != nil || ace == nil || ace.Header.AceSize < 16 {
			return applianceLedgerUnavailable
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return applianceLedgerUnavailable
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || !private && ace.Mask&writeMask == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !private && sid.IsValid() && sid.String() == "S-1-3-0" &&
			ace.Header.AceFlags&windows.CONTAINER_INHERIT_ACE != 0 {
			continue // CREATOR OWNER is replaced on inherited child ACEs.
		}
		if !sid.IsValid() || !trusted[sid.String()] {
			return applianceLedgerUnavailable
		}
	}
	return nil
}

func openApplianceKey(parent registry.Key, name string, access uint32) (registry.Key, error) {
	segment, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	var handle windows.Handle
	err = windows.RegOpenKeyEx(windows.Handle(parent), segment, applianceOpenLink, access|registry.WOW64_64KEY, &handle)
	return registry.Key(handle), err
}

func readApplianceRecord(parent registry.Key, trusted map[string]bool, name string, contents []byte) error {
	saved, err := readApplianceRecordBytes(parent, trusted, name, applianceLedgerRecordLimit)
	if err != nil || !bytes.Equal(saved, contents) {
		return applianceLedgerUnavailable
	}
	return nil
}

func readApplianceRecordBytes(parent registry.Key, trusted map[string]bool, name string, limit int) ([]byte, error) {
	key, err := openApplianceKey(parent, name, registry.QUERY_VALUE|windows.READ_CONTROL)
	if err != nil {
		return nil, err
	}
	defer key.Close()
	if validateApplianceKey(key, trusted, true) != nil {
		return nil, applianceLedgerUnavailable
	}
	// Query a fixed-size buffer. An unexpected type/length or a partial record
	// must fence retries and can never confirm a previously intended effect.
	value, _ := windows.UTF16PtrFromString("Record")
	buf := make([]byte, limit+1)
	size, kind := uint32(len(buf)), uint32(0)
	if windows.RegQueryValueEx(windows.Handle(key), value, nil, &kind, &buf[0], &size) != nil ||
		kind != registry.BINARY || size < 1 || size > uint32(limit) {
		return nil, applianceLedgerUnavailable
	}
	return buf[:size], nil
}

func createApplianceKey(parent registry.Key, sddl, name string, access uint32) (registry.Key, bool, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return 0, false, applianceLedgerUnavailable
	}
	segment, _ := windows.UTF16PtrFromString(name)
	attributes := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	var handle windows.Handle
	var disposition uint32
	rc, _, _ := applianceRegCreate.Call(uintptr(parent), uintptr(unsafe.Pointer(segment)), 0, 0, 0,
		uintptr(registry.WOW64_64KEY|access),
		uintptr(unsafe.Pointer(&attributes)), uintptr(unsafe.Pointer(&handle)), uintptr(unsafe.Pointer(&disposition)))
	if rc != 0 || disposition != 1 && disposition != 2 {
		return 0, false, applianceLedgerUnavailable
	}
	return registry.Key(handle), disposition == 1, nil
}

func flushApplianceKey(key registry.Key) error {
	if rc, _, _ := applianceRegFlush.Call(uintptr(key)); rc != 0 {
		return applianceLedgerUnavailable
	}
	return nil
}

func createApplianceRecord(parent registry.Key, trusted map[string]bool, sddl, name string, contents []byte) (bool, error) {
	return createBoundedApplianceRecord(parent, trusted, sddl, name, contents, applianceLedgerRecordLimit)
}

func createBoundedApplianceRecord(parent registry.Key, trusted map[string]bool, sddl, name string, contents []byte, limit int) (bool, error) {
	if len(contents) < 1 || len(contents) > limit {
		return false, applianceLedgerUnavailable
	}
	key, created, err := createApplianceKey(parent, sddl, name, registry.QUERY_VALUE|registry.SET_VALUE|windows.READ_CONTROL)
	if err != nil {
		return false, err
	}
	defer key.Close()
	if !created {
		return false, nil
	}
	if validateApplianceKey(key, trusted, true) != nil || key.SetBinaryValue("Record", contents) != nil {
		return false, applianceLedgerUnavailable
	}
	// RegFlushKey completes synchronous hive persistence, including the newly
	// created key. Uncertain writes leave the record held, never deleted here.
	if flushApplianceKey(key) != nil {
		return false, applianceLedgerUnavailable
	}
	saved, err := readApplianceRecordBytes(parent, trusted, name, limit)
	if err != nil || !bytes.Equal(saved, contents) {
		return false, applianceLedgerUnavailable
	}
	return true, nil
}

// readApplianceIntentForOwner uses only the exact operation key and confirms
// the stored execution intent and its original durable ownership.
func readApplianceIntentForOwner(parent registry.Key, trusted map[string]bool, encodedLocator string, output io.Writer) error {
	locatorBytes, err := base64.StdEncoding.Strict().DecodeString(encodedLocator)
	var locator applianceLedgerRecord
	if err != nil || len(locatorBytes) > applianceLedgerRecordLimit ||
		base64.StdEncoding.EncodeToString(locatorBytes) != encodedLocator ||
		json.Unmarshal(locatorBytes, &locator) != nil || !applianceDigest.MatchString(locator.OperationID) {
		return applianceLedgerUnavailable
	}
	intentBytes, err := readApplianceRecordBytes(parent, trusted, "Intent-"+locator.OperationID, applianceLedgerRecordLimit)
	var intent applianceLedgerRecord
	if err != nil || json.Unmarshal(intentBytes, &intent) != nil {
		return applianceLedgerUnavailable
	}
	intent.PlanSHA256 = ""
	storedLocator, err := json.Marshal(intent)
	if err != nil || !bytes.Equal(append(storedLocator, '\n'), locatorBytes) {
		return applianceLedgerUnavailable
	}
	if _, _, err := confirmCheckpointOwner(parent, trusted, intentBytes); err != nil {
		return applianceLedgerUnavailable
	}
	return json.NewEncoder(output).Encode(struct {
		Status string `json:"status"`
		Intent string `json:"intent"`
	}{Status: "intent-found", Intent: base64.StdEncoding.EncodeToString(intentBytes)})
}

func runApplianceLedger(parent registry.Key, trusted map[string]bool, sddl string, input io.Reader, output io.Writer) error {
	raw, err := io.ReadAll(io.LimitReader(input, 32769))
	var request applianceLedgerRequest
	if err != nil || len(raw) > 32768 || json.Unmarshal(raw, &request) != nil || validateApplianceKey(parent, trusted, true) != nil {
		return applianceLedgerUnavailable
	}
	canonical, err := json.Marshal(request)
	if err != nil || !bytes.Equal(raw, canonical) {
		return applianceLedgerUnavailable
	}
	if strings.HasPrefix(request.Command, "owner-") {
		return runApplianceOwnerRenewal(parent, trusted, sddl, request, output)
	}
	if request.ObservationSHA256 != "" || request.FingerprintSHA256 != "" {
		return applianceLedgerUnavailable
	}
	if request.Command == "vendor-exclusion-acquire" || request.Command == "vendor-exclusion-assert" {
		return runApplianceVendorExclusion(parent, trusted, sddl, request, output)
	}
	if request.DestinationKind != "" || request.ApplianceSHA256 != "" || request.OriginSHA256 != "" {
		return applianceLedgerUnavailable
	}
	if request.Command == "checkpoint-append" || request.Command == "checkpoint-read" {
		return runApplianceCheckpoints(parent, trusted, sddl, request, output)
	}
	if len(raw) > 4096 || request.Sequence != 0 || request.PreviousSHA256 != "" || request.Checkpoint != "" {
		return applianceLedgerUnavailable
	}
	if request.Command == "intent-read-for-owner" {
		return readApplianceIntentForOwner(parent, trusted, request.Record, output)
	}
	status := "ready"
	if request.Command != "probe" || request.Record != "" {
		contents, err := base64.StdEncoding.Strict().DecodeString(request.Record)
		if err != nil {
			return applianceLedgerUnavailable
		}
		name, err := applianceRecordKey(contents)
		if err != nil {
			return err
		}
		switch request.Command {
		case "write":
			created, err := createApplianceRecord(parent, trusted, sddl, name, contents)
			if err != nil {
				return err
			}
			status = "held"
			if created {
				status = "created"
			}
		case "read":
			if strings.HasPrefix(name, "Owner-") {
				_, err = confirmApplianceOwner(parent, trusted, contents)
			} else {
				err = readApplianceRecord(parent, trusted, name, contents)
			}
			if err != nil {
				return err
			}
			status = "verified"
		default:
			return applianceLedgerUnavailable
		}
	}
	return json.NewEncoder(output).Encode(struct {
		Status string `json:"status"`
	}{Status: status})
}

func installedLedgerPrincipals() map[string]bool {
	return map[string]bool{
		"S-1-5-18": true, "S-1-5-32-544": true,
		"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": true, // TrustedInstaller
	}
}

func ensureApplianceKey(parent registry.Key, name string, access uint32, trusted map[string]bool, sddl string,
	private, allowCreate bool) (registry.Key, error) {
	key, err := openApplianceKey(parent, name, access)
	if allowCreate && errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		fresh, _, createErr := createApplianceKey(parent, sddl, name, access)
		if createErr != nil {
			return 0, createErr
		}
		fresh.Close()
		key, err = openApplianceKey(parent, name, access)
	}
	if err != nil {
		return 0, applianceLedgerUnavailable
	}
	if validateApplianceKey(key, trusted, private) != nil {
		key.Close()
		return 0, applianceLedgerUnavailable
	}
	if allowCreate && flushApplianceKey(key) != nil {
		key.Close()
		return 0, applianceLedgerUnavailable
	}
	return key, nil
}

func withInstalledApplianceLedger(initialize bool, use func(registry.Key, map[string]bool) error) error {
	release, err := attestInstalledApplianceHost()
	if err != nil {
		return applianceLedgerUnavailable
	}
	defer release()
	trusted := installedLedgerPrincipals()
	segments := []string{"SOFTWARE", "TokenTimerAgent", "ApplianceLedgerV1"}
	parent := registry.LOCAL_MACHINE
	for index, segment := range segments {
		isRoot := index == len(segments)-1
		access := uint32(registry.QUERY_VALUE | windows.READ_CONTROL)
		if isRoot || initialize {
			access |= registry.CREATE_SUB_KEY
		}
		key, err := ensureApplianceKey(parent, segment, access, trusted, installedApplianceLedgerSDDL,
			isRoot || index == 1, initialize && index != 0)
		if err != nil {
			return applianceLedgerUnavailable
		}
		defer key.Close()
		parent = key
	}
	return use(parent, trusted)
}

func runInstalledApplianceLedger(input io.Reader, output io.Writer) error {
	return withInstalledApplianceLedger(false, func(parent registry.Key, trusted map[string]bool) error {
		return runApplianceLedger(parent, trusted, installedApplianceLedgerSDDL, input, output)
	})
}

func initializeInstalledApplianceLedger() error {
	return withInstalledApplianceLedger(true, func(registry.Key, map[string]bool) error { return nil })
}
