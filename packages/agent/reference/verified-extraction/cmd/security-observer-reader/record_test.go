package main

import (
	"strings"
	"testing"
)

const sample4688 = `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-A5BA-3E3B0328C30D}"/>
    <EventID>4688</EventID>
    <Keywords>0x8020000000000000</Keywords>
    <TimeCreated SystemTime="2026-12-08T00:00:00.0000000Z"/>
    <EventRecordID>91</EventRecordID>
    <Channel>Security</Channel>
    <Computer>member.lab.certops.test</Computer>
  </System>
  <EventData>
    <Data Name="SubjectUserSid">S-1-5-18</Data>
    <Data Name="NewProcessName">C:\Windows\System32\cmd.exe</Data>
    <Data Name="CommandLine">"C:\Windows\System32\cmd.exe" /d /q /c rem tokentimer-observation-abc</Data>
  </EventData>
</Event>`

func TestParseSecurityEvent(t *testing.T) {
	record, err := parseSecurityEvent(sample4688, "MEMBER.lab.certops.test")
	if err != nil {
		t.Fatal(err)
	}
	if record.ID != 4688 || record.RecordID != "91" || record.Channel != "Security" || record.Provider != securityProvider {
		t.Fatalf("record identity %+v", record)
	}
	if record.Fields["CommandLine"] == "" || record.Fields["Keywords"] != "0x8020000000000000" {
		t.Fatalf("fields %+v", record.Fields)
	}
	if record.AuditTimeFileTime != "01dd86a7115dc000" {
		t.Fatalf("filetime %s", record.AuditTimeFileTime)
	}
	later, err := parseSecurityEvent(strings.Replace(sample4688,
		"2026-12-08T00:00:00.0000000Z", "2026-12-08T00:00:01.0000000Z", 1), "MEMBER.lab.certops.test")
	if err != nil || later.AuditTimeFileTime != "01dd86a711f65680" {
		t.Fatalf("next filetime %s %v", later.AuditTimeFileTime, err)
	}
	if _, err = parseSecurityEvent(sample4688, "other.example"); err == nil {
		t.Fatal("foreign computer accepted")
	}
}

func TestBookmarkFloor(t *testing.T) {
	id, err := bookmarkRecordID(`<BookmarkList><Bookmark Channel="Security" RecordId="90" IsCurrent="true"/></BookmarkList>`)
	if err != nil || id != "90" {
		t.Fatalf("bookmark %s %v", id, err)
	}
	if _, err = bookmarkRecordID(`<BookmarkList></BookmarkList>`); err == nil {
		t.Fatal("empty bookmark accepted")
	}
}
