//go:build reviewedrecoveryexperiment

package verifiedextraction

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"
)

// The case uses the documented stock 5061 shape, with inert identifiers and
// test signers. It exercises the verifier without running a Windows key API.
func namedCNGFixture(t *testing.T) (StoreNamedCNGGenerationScope, storeNamedCNGAudit, storeNamedCNGCalls) {
	t.Helper()
	publicKey := &rsa.PublicKey{N: new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 2047), big.NewInt(137)), E: 65537}
	der, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(der)
	when := time.Date(2026, 11, 24, 18, 40, 30, 231000000, time.UTC)
	auditTicks := uint64(when.Unix()+11644473600)*10000000 + uint64(when.Nanosecond()/100)
	stamp := func(ticks uint64) string { return fmt.Sprintf("%016x", ticks) }
	scope := StoreNamedCNGGenerationScope{
		Binding: StoreObservationBinding{
			ArchiveSHA256: strings.Repeat("a", 64), CollectorSHA256: strings.Repeat("b", 64),
			PreparationSHA256: strings.Repeat("c", 64), ObservationRunID: strings.Repeat("d", 32),
			CaptureID: strings.Repeat("e", 32), ExpiresUnixMs: time.Now().Add(time.Minute).UnixMilli(),
		},
		LifetimeID: strings.Repeat("5", 32), Challenge: strings.Repeat("6", 64),
		Sequence: 3, PreviousSHA: strings.Repeat("7", 64),
		Caller:      StoreObservationHost{PID: 124, CreatedTime: stamp(auditTicks - 200)},
		CallerImage: strings.Repeat("8", 64), Computer: "member.example.test",
		ContainerName: "tokentimer-enr-00000000-0000-0000-0000-000000000001",
		Algorithm:     "RSA", LogonID: "0x3e7", CSRKeySHA: hex.EncodeToString(digest[:]), AfterRecordID: "6000",
	}
	xml := fmt.Sprintf(`<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
<Provider Name="Microsoft-Windows-Security-Auditing" Guid="%s"/>
<EventID>5061</EventID><Version>0</Version><Keywords>0x8020000000000000</Keywords>
<TimeCreated SystemTime="%s"/><EventRecordID>6120</EventRecordID><Execution ProcessID="628" ThreadID="748"/>
<Channel>Security</Channel><Computer>%s</Computer></System><EventData>
<Data Name="SubjectUserSid">S-1-5-18</Data><Data Name="SubjectLogonId">0x3e7</Data>
<Data Name="ProviderName">Microsoft Software Key Storage Provider</Data><Data Name="AlgorithmName">RSA</Data>
<Data Name="KeyName">%s</Data><Data Name="KeyType">%%%%2499</Data>
<Data Name="Operation">%%%%2481</Data><Data Name="ReturnCode">0x0</Data></EventData></Event>`,
		storeCNGSecurityProvider, when.Format(time.RFC3339Nano), scope.Computer, scope.ContainerName)
	audit := storeNamedCNGAudit{Schema: "certops-adcs-store-named-cng-security-v1", Scope: scope,
		EventXML: []byte(xml), Bookmark: []byte(`<BookmarkList><Bookmark Channel='Security' RecordId='6120' IsCurrent='true'/></BookmarkList>`)}
	handle := strings.Repeat("9", 64)
	calls := storeNamedCNGCalls{Schema: "certops-adcs-store-named-cng-calls-v1", Scope: scope,
		Create: storeNamedCNGCall{API: "NCryptCreatePersistedKey", Status: "00000000", HandleSHA: handle,
			Started: stamp(auditTicks - 50), Completed: stamp(auditTicks - 20)},
		Flags: 0x20,
		Finalize: storeNamedCNGCall{API: "NCryptFinalizeKey", Status: "00000000", HandleSHA: handle,
			Started: stamp(auditTicks - 10), Completed: stamp(auditTicks + 10)},
		PublicDER: der}
	return scope, audit, calls
}

func signNamedCNGFixture(t *testing.T, audit storeNamedCNGAudit, calls storeNamedCNGCalls) (
	StoreNamedCNGGenerationEvidence, ed25519.PublicKey, ed25519.PublicKey) {
	t.Helper()
	auditKey, auditSigner, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	callsKey, callsSigner, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	marshal := func(value any) []byte {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	auditBytes, callBytes := marshal(audit), marshal(calls)
	proof := StoreNamedCNGGenerationEvidence{Audit: auditBytes, AuditSignature: ed25519.Sign(auditSigner, auditBytes),
		Calls: callBytes, CallsSignature: ed25519.Sign(callsSigner, callBytes)}
	return proof, auditKey, callsKey
}

func TestStoreNamedCNGJoinsSignedSuccessfulCreationAndFinalizationWithStockAudit(t *testing.T) {
	scope, audit, calls := namedCNGFixture(t)
	proof, auditKey, callsKey := signNamedCNGFixture(t, audit, calls)
	record, err := VerifyStoreNamedCNGGeneration(scope, proof, auditKey, callsKey)
	if err != nil || record != 6120 {
		t.Fatalf("valid named CNG evidence got %d, %v", record, err)
	}
}

func TestStoreNamedCNGRefusesForeignOrAmbiguousCallReceipts(t *testing.T) {
	for _, scenario := range []struct {
		name string
		edit func(*storeNamedCNGCalls)
	}{
		{"call from a different process", func(c *storeNamedCNGCalls) { c.Scope.Caller.PID++ }},
		{"different process birth", func(c *storeNamedCNGCalls) { c.Scope.Caller.CreatedTime = strings.Repeat("0", 16) }},
		{"stale challenge", func(c *storeNamedCNGCalls) { c.Scope.Challenge = strings.Repeat("2", 64) }},
		{"different media", func(c *storeNamedCNGCalls) { c.Scope.Binding.ArchiveSHA256 = strings.Repeat("2", 64) }},
		{"creation failed", func(c *storeNamedCNGCalls) { c.Create.Status = "8009000f" }},
		{"failed finalize", func(c *storeNamedCNGCalls) { c.Finalize.Status = "80090026" }},
		{"different handle", func(c *storeNamedCNGCalls) { c.Finalize.HandleSHA = strings.Repeat("7", 64) }},
		{"existing key opened", func(c *storeNamedCNGCalls) { c.Create.API = "NCryptOpenKey" }},
		{"existing key imported", func(c *storeNamedCNGCalls) { c.Create.API = "NCryptImportKey" }},
		{"overwrite allowed", func(c *storeNamedCNGCalls) { c.Flags = 0xa0 }},
		{"CSR from a different key", func(c *storeNamedCNGCalls) { c.PublicDER = nil }},
		{"call without time boundary", func(c *storeNamedCNGCalls) { c.Finalize.Completed = "" }},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			scope, audit, calls := namedCNGFixture(t)
			scenario.edit(&calls)
			proof, auditKey, callsKey := signNamedCNGFixture(t, audit, calls)
			if _, err := VerifyStoreNamedCNGGeneration(scope, proof, auditKey, callsKey); err == nil {
				t.Fatal("ambiguous or substituted native call was accepted")
			}
		})
	}
}

func TestStoreNamedCNGRefusesForeignOrAmbiguousNativeAudit(t *testing.T) {
	for _, scenario := range []struct {
		name, old, replacement string
		bookmark               bool
	}{
		{"bookmark from another event", "6120", "6121", true},
		{"replayed audit", "6120", "6000", false},
		{"process health event", ">5061<", ">4688<", false},
		{"operational write", ">5061<", ">9<", false},
		{"only an Open Key audit", "%%2481", "%%2480", false},
		{"failed audit", ">0x0<", ">0x8009000f<", false},
		{"audit without success keyword", "0x8020000000000000", "0x8010000000000000", false},
		{"wrong original logon", "0x3e7", "0x3e8", false},
		{"wrong original SID", "S-1-5-18", "S-1-5-19", false},
		{"wrong named container", "000000000001", "000000000002", false},
		{"ambiguous provider", `<Provider Name=`, `<Provider Name='Other' Name=`, false},
		{"ambiguous operation", "</EventData>", "<Data Name='Operation'>%%2481</Data></EventData>", false},
		{"outside native call interval", "18:40:30.231", "18:40:29.231", false},
		{"trailing Windows record", "</Event>", "</Event><Event/>", false},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			scope, audit, calls := namedCNGFixture(t)
			event := &audit.EventXML
			if scenario.bookmark {
				event = &audit.Bookmark
			}
			*event = []byte(strings.Replace(string(*event), scenario.old, scenario.replacement, 1))
			proof, auditKey, callsKey := signNamedCNGFixture(t, audit, calls)
			if _, err := VerifyStoreNamedCNGGeneration(scope, proof, auditKey, callsKey); err == nil {
				t.Fatal("ambiguous or substituted audit was accepted")
			}
		})
	}
}

func TestStoreNamedCNGRequiresBothDistinctOriginalSignatures(t *testing.T) {
	scope, audit, calls := namedCNGFixture(t)
	proof, auditKey, callsKey := signNamedCNGFixture(t, audit, calls)
	if _, err := VerifyStoreNamedCNGGeneration(scope, proof, auditKey, auditKey); err == nil {
		t.Fatal("same authority was accepted")
	}
	proof.Audit[0] = '['
	if _, err := VerifyStoreNamedCNGGeneration(scope, proof, auditKey, callsKey); err == nil {
		t.Fatal("changed original signed audit bytes were accepted")
	}
}
