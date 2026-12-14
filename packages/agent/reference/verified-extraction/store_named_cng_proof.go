//go:build reviewedrecoveryexperiment

package verifiedextraction

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const storeCNGSoftwareProvider = "Microsoft Software Key Storage Provider"
const storeCNGSystemSID = "S-1-5-18"
const storeCNGSecurityProvider = "{54849625-5478-4994-A5BA-3E3B0328C30D}"

var storeNamedCNGContainer = regexp.MustCompile(`^tokentimer-enr-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
var storeNamedCNGLogon = regexp.MustCompile(`^0x[1-9a-f][0-9a-f]{0,15}$`)
var storeNamedCNGComputer = regexp.MustCompile(`^[a-zA-Z0-9.-]{1,255}$`)

// StoreNamedCNGGenerationScope is supplied by the original protected runner.
// Caller is the observed native API caller, which can differ from the relay's
// collector process. The CSR key digest is independently known to the runner.
type StoreNamedCNGGenerationScope struct {
	Binding       StoreObservationBinding `json:"binding"`
	LifetimeID    string                  `json:"lifetimeId"`
	Challenge     string                  `json:"challenge"`
	Sequence      uint64                  `json:"sequence"`
	PreviousSHA   string                  `json:"previousSha256"`
	Caller        StoreObservationHost    `json:"caller"`
	CallerImage   string                  `json:"callerImageSha256"`
	Computer      string                  `json:"computer"`
	ContainerName string                  `json:"containerName"`
	Algorithm     string                  `json:"algorithm"`
	LogonID       string                  `json:"logonId"`
	CSRKeySHA     string                  `json:"csrSpkiSha256"`
	AfterRecordID string                  `json:"afterRecordId"`
}

// StoreNamedCNGGenerationEvidence holds the exact bytes from two protected
// roles. The audit role delivers the original Security XML and bookmark. The
// call role measures Windows create and finalize of the same native handle.
type StoreNamedCNGGenerationEvidence struct {
	Audit          []byte `json:"audit"`
	AuditSignature []byte `json:"auditSignature"`
	Calls          []byte `json:"calls"`
	CallsSignature []byte `json:"callsSignature"`
}

type storeNamedCNGAudit struct {
	Schema   string                       `json:"schema"`
	Scope    StoreNamedCNGGenerationScope `json:"scope"`
	EventXML []byte                       `json:"eventXml"`
	Bookmark []byte                       `json:"bookmark"`
}

type storeNamedCNGCall struct {
	API       string `json:"api"`
	Status    string `json:"status"`
	HandleSHA string `json:"handleSha256"`
	Started   string `json:"startedFileTime"`
	Completed string `json:"completedFileTime"`
}

type storeNamedCNGCalls struct {
	Schema    string                       `json:"schema"`
	Scope     StoreNamedCNGGenerationScope `json:"scope"`
	Create    storeNamedCNGCall            `json:"create"`
	Flags     uint32                       `json:"createFlags"`
	Finalize  storeNamedCNGCall            `json:"finalize"`
	PublicDER []byte                       `json:"publicKeySpkiDer"`
}

type storeNamedCNGXML struct {
	XMLName xml.Name `xml:"http://schemas.microsoft.com/win/2004/08/events/event Event"`
	System  []struct {
		EventID  []string `xml:"EventID"`
		RecordID []string `xml:"EventRecordID"`
		Computer []string `xml:"Computer"`
		Channel  []string `xml:"Channel"`
		Keywords []string `xml:"Keywords"`
		Provider []struct {
			GUID string `xml:"Guid,attr"`
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		Time []struct {
			Value string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	EventData []struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
}

type storeNamedCNGBookmark struct {
	XMLName xml.Name `xml:"BookmarkList"`
	Entries []struct {
		ID      string `xml:"RecordId,attr"`
		Channel string `xml:"Channel,attr"`
		Current bool   `xml:"IsCurrent,attr"`
	} `xml:"Bookmark"`
}

// VerifyStoreNamedCNGGeneration joins a successful stock 5061 and independent
// create/finalize evidence. This function verifies one generation, not the
// source's continuity, idle health, or retention. Those checks remain required
// for each relay cut, even when this function verifies a completed generation.
func VerifyStoreNamedCNGGeneration(scope StoreNamedCNGGenerationScope, proof StoreNamedCNGGenerationEvidence,
	auditKey, callsKey ed25519.PublicKey) (uint64, error) {
	binding := scope.Binding
	remaining := time.Until(time.UnixMilli(binding.ExpiresUnixMs))
	after, afterErr := strconv.ParseUint(scope.AfterRecordID, 10, 64)
	if !digest.MatchString(binding.ArchiveSHA256) || !digest.MatchString(binding.CollectorSHA256) ||
		!digest.MatchString(binding.PreparationSHA256) || !storeID.MatchString(binding.ObservationRunID) ||
		!storeID.MatchString(binding.CaptureID) || remaining <= 0 || remaining > 4*time.Hour ||
		!digest.MatchString(scope.Challenge) || scope.Sequence == 0 || !digest.MatchString(scope.PreviousSHA) ||
		!storeID.MatchString(scope.LifetimeID) || scope.Caller.PID == 0 || !digest.MatchString(scope.CallerImage) ||
		!storeNamedCNGComputer.MatchString(scope.Computer) || !storeNamedCNGContainer.MatchString(scope.ContainerName) ||
		!storeNamedCNGLogon.MatchString(scope.LogonID) || !digest.MatchString(scope.CSRKeySHA) ||
		afterErr != nil || after == 0 || scope.AfterRecordID != strconv.FormatUint(after, 10) || bytes.Equal(auditKey, callsKey) {
		return 0, errors.New("invalid or non-independent named CNG authorities and scope")
	}
	var audit storeNamedCNGAudit
	var calls storeNamedCNGCalls
	if !decodeStoreNamedCNGSigned(proof.Audit, proof.AuditSignature, auditKey, &audit) ||
		!decodeStoreNamedCNGSigned(proof.Calls, proof.CallsSignature, callsKey, &calls) ||
		audit.Schema != "certops-adcs-store-named-cng-security-v1" ||
		calls.Schema != "certops-adcs-store-named-cng-calls-v1" || audit.Scope != scope || calls.Scope != scope {
		return 0, errors.New("original named CNG audit or callback signature/scope differs")
	}
	processBorn := namedCNGFileTime(scope.Caller.CreatedTime)
	createFrom, createUntil := namedCNGFileTime(calls.Create.Started), namedCNGFileTime(calls.Create.Completed)
	finalFrom, finalUntil := namedCNGFileTime(calls.Finalize.Started), namedCNGFileTime(calls.Finalize.Completed)
	// A new machine-key create, allowing only optional silent operation.
	if calls.Create.API != "NCryptCreatePersistedKey" || calls.Finalize.API != "NCryptFinalizeKey" ||
		calls.Create.Status != "00000000" || calls.Finalize.Status != "00000000" ||
		!digest.MatchString(calls.Create.HandleSHA) || calls.Create.HandleSHA != calls.Finalize.HandleSHA ||
		(calls.Flags != 0x20 && calls.Flags != 0x60) ||
		processBorn == 0 || createFrom < processBorn || createUntil < createFrom ||
		finalFrom < createUntil || finalUntil < finalFrom ||
		!namedCNGMatchesPublicKey(scope, calls.PublicDER) {
		return 0, errors.New("successful original named CNG create/finalize with the same key and CSR required")
	}
	return verifyStoreNamedCNGXML(scope, audit.EventXML, audit.Bookmark, after, createFrom, finalUntil)
}

func decodeStoreNamedCNGSigned(raw, signature []byte, key ed25519.PublicKey, output any) bool {
	if len(raw) == 0 || len(raw) > 256<<10 || len(key) != ed25519.PublicKeySize ||
		len(signature) != ed25519.SignatureSize || !ed25519.Verify(key, raw, signature) {
		return false
	}
	tokens := json.NewDecoder(bytes.NewReader(raw))
	if checkJSONValue(tokens, 0) != nil {
		return false
	}
	if _, err := tokens.Token(); err != io.EOF {
		return false
	}
	decode := json.NewDecoder(bytes.NewReader(raw))
	decode.DisallowUnknownFields()
	return decode.Decode(output) == nil
}

func namedCNGFileTime(raw string) uint64 {
	if !storeFileTime.MatchString(raw) {
		return 0
	}
	value, _ := strconv.ParseUint(raw, 16, 64)
	return value
}

func namedCNGMatchesPublicKey(scope StoreNamedCNGGenerationScope, der []byte) bool {
	if len(der) == 0 || len(der) > 4096 {
		return false
	}
	sum := sha256.Sum256(der)
	if scope.CSRKeySHA != hex.EncodeToString(sum[:]) {
		return false
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return false
	}
	switch public := key.(type) {
	case *rsa.PublicKey:
		return scope.Algorithm == "RSA"
	case *ecdsa.PublicKey:
		return scope.Algorithm == "ECDSA_"+strings.ReplaceAll(public.Curve.Params().Name, "-", "")
	default:
		return false
	}
}

func singleStoreNamedCNGXML(raw []byte, output any) bool {
	if len(raw) == 0 || len(raw) > 128<<10 {
		return false
	}
	decoder := xml.NewDecoder(bytes.NewReader(raw))
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return false
		}
		switch node := token.(type) {
		case xml.Directive:
			return false
		case xml.StartElement:
			attributes := make(map[xml.Name]bool, len(node.Attr))
			for _, attr := range node.Attr {
				if attributes[attr.Name] {
					return false
				}
				attributes[attr.Name] = true
			}
		}
	}
	decoder = xml.NewDecoder(bytes.NewReader(raw))
	if decoder.Decode(output) != nil {
		return false
	}
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return true
		}
		text, ok := token.(xml.CharData)
		if err != nil || !ok || len(bytes.TrimSpace(text)) != 0 {
			return false
		}
	}
}

func verifyStoreNamedCNGXML(scope StoreNamedCNGGenerationScope, raw, bookmark []byte, after, from, to uint64) (uint64, error) {
	var event storeNamedCNGXML
	var cursor storeNamedCNGBookmark
	if !singleStoreNamedCNGXML(raw, &event) || !singleStoreNamedCNGXML(bookmark, &cursor) ||
		len(event.System) != 1 || len(event.EventData) != 1 || len(cursor.Entries) != 1 {
		return 0, errors.New("original bounded CNG audit XML and bookmark required")
	}
	system := event.System[0]
	entry := cursor.Entries[0]
	record, err := strconv.ParseUint(entry.ID, 10, 64)
	if err != nil || entry.ID != strconv.FormatUint(record, 10) || record <= after ||
		!entry.Current || entry.Channel != "Security" ||
		len(system.Channel) != 1 || system.Channel[0] != "Security" ||
		len(system.EventID) != 1 || system.EventID[0] != "5061" ||
		len(system.RecordID) != 1 || system.RecordID[0] != entry.ID ||
		len(system.Computer) != 1 || !strings.EqualFold(system.Computer[0], scope.Computer) ||
		len(system.Provider) != 1 || system.Provider[0].Name != "Microsoft-Windows-Security-Auditing" ||
		!strings.EqualFold(system.Provider[0].GUID, storeCNGSecurityProvider) ||
		len(system.Keywords) != 1 || system.Keywords[0] != "0x8020000000000000" || len(system.Time) != 1 {
		return 0, errors.New("original successful 5061 record, host or bookmark differs")
	}
	auditTime, err := time.Parse(time.RFC3339Nano, system.Time[0].Value)
	if err != nil || auditTime.Year() < 2000 || auditTime.Year() > 9999 || auditTime.Nanosecond()%100 != 0 {
		return 0, errors.New("original 5061 timestamp has no exact FILETIME")
	}
	auditTicks := uint64(auditTime.Unix()+11644473600)*10000000 + uint64(auditTime.Nanosecond()/100)
	if auditTicks < from || auditTicks > to {
		return 0, errors.New("original 5061 is outside the observed native generation interval")
	}
	data := event.EventData[0].Data
	fields := make(map[string]string, len(data))
	for _, field := range data {
		if _, exists := fields[field.Name]; exists || field.Name == "" {
			return 0, errors.New("ambiguous CNG audit fields")
		}
		fields[field.Name] = field.Value
	}
	if fields["Operation"] != "%%2481" || fields["ReturnCode"] != "0x0" || fields["KeyType"] != "%%2499" ||
		fields["ProviderName"] != storeCNGSoftwareProvider || fields["AlgorithmName"] != scope.Algorithm ||
		fields["KeyName"] != scope.ContainerName || fields["SubjectUserSid"] != storeCNGSystemSID ||
		fields["SubjectLogonId"] != scope.LogonID {
		return 0, errors.New("original named machine key creation, provider or logon differs")
	}
	return record, nil
}
