//go:build windows

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"golang.org/x/sys/windows/registry"
)

func TestApplianceLedgerOwnerRenewal(t *testing.T) {
	_, key, trusted, sddl := newApplianceFixture(t)
	encode := base64.StdEncoding.EncodeToString
	digest := func(letter string) string { return strings.Repeat(letter, 64) }
	call := func(request applianceLedgerRequest) string {
		t.Helper()
		wire, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		if runApplianceLedger(key, trusted, sddl, bytes.NewReader(wire), &output) != nil {
			if output.Len() != 0 {
				t.Fatal("a refusal must not return a reply")
			}
			return "refused"
		}
		var reply struct{ Status string }
		if json.Unmarshal(output.Bytes(), &reply) != nil {
			t.Fatal("invalid reply")
		}
		return reply.Status
	}
	expect := func(label, want string, request applianceLedgerRequest) {
		t.Helper()
		if got := call(request); got != want {
			t.Fatalf("%s: got %s, want %s", label, got, want)
		}
	}
	records := func(name, operation, domain string) ([]byte, []byte) {
		record := applianceLedgerRecord{Version: 1, WorkspaceID: "11111111-2222-4333-8444-555555555555",
			JobID: name + "-job", OwnerClaimID: name + "-claim", OperationID: digest(operation), MutationDomainSHA256: digest(domain)}
		owner, _ := json.Marshal(record)
		record.OwnerJobID, record.JobID, record.AgentID, record.PlanSHA256 = record.JobID, "", "fixture-agent", digest("9")
		intent, _ := json.Marshal(record)
		return append(owner, '\n'), append(intent, '\n')
	}
	write := func(record []byte) applianceLedgerRequest {
		return applianceLedgerRequest{Command: "write", Record: encode(record)}
	}
	read := func(record []byte) applianceLedgerRequest {
		return applianceLedgerRequest{Command: "read", Record: encode(record)}
	}
	observe := func(owner []byte, observation, fingerprint string) applianceLedgerRequest {
		return applianceLedgerRequest{Command: "owner-observe", Record: encode(owner),
			ObservationSHA256: digest(observation), FingerprintSHA256: digest(fingerprint)}
	}
	extend := func(previous, next []byte, observation, fingerprint string) applianceLedgerRequest {
		return applianceLedgerRequest{Command: "owner-extend", Record: encode(next), PreviousSHA256: checkpointSHA256(previous),
			ObservationSHA256: digest(observation), FingerprintSHA256: digest(fingerprint)}
	}
	exclusion := func(command string, intent []byte, origin string) applianceLedgerRequest {
		return applianceLedgerRequest{Command: "vendor-exclusion-" + command, Record: encode(intent),
			DestinationKind: "fixture-appliance", ApplianceSHA256: digest("5"), OriginSHA256: digest(origin)}
	}
	first, firstIntent := records("first", "a", "0")
	second, secondIntent := records("second", "b", "0")
	third, thirdIntent := records("third", "c", "0")
	fourth, _ := records("fourth", "d", "0")
	other, otherIntent := records("other", "e", "f")

	expect("renewal without a ledger", "refused", extend(first, second, "1", "2"))
	expect("first owner", "created", write(first))
	expect("first intent", "created", write(firstIntent))
	expect("first exclusion", "vendor-exclusion-acquired", exclusion("acquire", firstIntent, "6"))
	expect("renewal without an observation", "refused", extend(first, second, "1", "2"))
	expect("observation by another owner", "refused", observe(second, "1", "1"))
	expect("observation", "owner-observed", observe(first, "1", "1"))
	expect("identical observation", "owner-observed", observe(first, "1", "1"))
	expect("conflicting observation", "refused", observe(first, "1", "2"))
	expect("unchanged certificate", "refused", extend(first, second, "1", "1"))
	expect("wrong predecessor", "refused", extend(third, second, "1", "2"))
	expect("other domain", "refused", extend(first, other, "1", "2"))
	for _, field := range [][2]string{{"second-job", "first-job"}, {"second-claim", "first-claim"}, {digest("b"), digest("a")}} {
		reused := bytes.Replace(second, []byte(field[0]), []byte(field[1]), 1)
		expect("reused identity", "refused", extend(first, reused, "1", "2"))
	}
	misused := read(first)
	misused.ObservationSHA256 = digest("1")
	expect("renewal field on an existing command", "refused", misused)
	expect("refusals keep the owner", "verified", read(first))

	expect("renewal", "owner-extended", extend(first, second, "1", "2"))
	expect("competing renewal", "refused", extend(first, third, "1", "3"))
	expect("replayed renewal", "refused", extend(first, second, "1", "2"))
	expect("previous owner", "refused", read(first))
	expect("current owner", "verified", read(second))
	expect("new first use", "held", write(third))
	root, _ := applianceRecordKey(first)
	if readApplianceRecord(key, trusted, root, first) != nil {
		t.Fatal("the original record changed")
	}
	expect("previous owner exclusion", "refused", exclusion("assert", firstIntent, "6"))
	expect("second intent", "created", write(secondIntent))
	expect("exclusion before acquisition", "refused", exclusion("assert", secondIntent, "6"))
	expect("different origin", "refused", exclusion("acquire", secondIntent, "7"))
	expect("second exclusion", "vendor-exclusion-acquired", exclusion("acquire", secondIntent, "6"))
	expect("second exclusion held", "vendor-exclusion-owned", exclusion("assert", secondIntent, "6"))
	expect("second exclusion replay", "refused", exclusion("acquire", secondIntent, "6"))

	expect("second observation", "owner-observed", observe(second, "2", "2"))
	expect("second renewal", "owner-extended", extend(second, third, "2", "3"))
	expect("third intent", "created", write(thirdIntent))
	expect("third exclusion", "vendor-exclusion-acquired", exclusion("acquire", thirdIntent, "6"))
	expect("third exclusion held", "vendor-exclusion-owned", exclusion("assert", thirdIntent, "6"))
	expect("other owner", "created", write(other))
	expect("other intent", "created", write(otherIntent))
	expect("unrelated domain on the same appliance", "refused", exclusion("acquire", otherIntent, "6"))

	partial, existed, err := registry.CreateKey(key, "Owner-Next-"+checkpointSHA256(third), registry.ALL_ACCESS|registry.WOW64_64KEY)
	if err != nil || existed {
		t.Fatalf("simulate a partial renewal: %v", err)
	}
	partial.Close()
	expect("partial renewal blocks the owner", "refused", read(third))
	expect("partial renewal blocks a successor", "refused", extend(third, fourth, "2", "4"))
}
