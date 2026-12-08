package main

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
	"time"
)

const securityProvider = "{54849625-5478-4994-a5ba-3e3b0328c30d}"

type securityRecord struct {
	Channel           string            `json:"channel"`
	Computer          string            `json:"computer"`
	Provider          string            `json:"provider"`
	ID                int               `json:"id"`
	RecordID          string            `json:"recordId"`
	AuditTimeFileTime string            `json:"auditTimeFileTime"`
	Fields            map[string]string `json:"fields"`
}

type securityDelivery struct {
	Bookmark string          `json:"Bookmark"`
	RawXML   string          `json:"RawXML"`
	Record   *securityRecord `json:"Record"`
}

func parseSecurityEvent(raw, expectedComputer string) (*securityRecord, error) {
	if raw == "" || len(raw) > 1<<20 || strings.TrimSpace(expectedComputer) == "" {
		return nil, errors.New("event input invalid")
	}
	dec := xml.NewDecoder(strings.NewReader(raw))
	var record securityRecord
	fields := map[string]string{}
	var section, dataName string
	var haveID, haveRecord, haveChannel, haveComputer, haveTime bool
	for {
		token, err := dec.Token()
		if err != nil {
			if err.Error() == "EOF" {
				break
			}
			return nil, errors.New("event xml invalid")
		}
		switch node := token.(type) {
		case xml.StartElement:
			switch node.Name.Local {
			case "System", "EventData":
				section = node.Name.Local
			case "Provider":
				if section == "System" {
					record.Provider = normalizeProvider(attr(node, "Guid"))
				}
			case "TimeCreated":
				if section == "System" {
					fileTime, convErr := fileTimeHex(attr(node, "SystemTime"))
					if convErr != nil {
						return nil, convErr
					}
					record.AuditTimeFileTime = fileTime
					haveTime = true
				}
			case "Data":
				if section == "EventData" {
					dataName = attr(node, "Name")
				}
			default:
				if section == "System" {
					dataName = node.Name.Local
				}
			}
		case xml.EndElement:
			if node.Name.Local == "System" || node.Name.Local == "EventData" {
				section = ""
			}
			if node.Name.Local == "Data" || node.Name.Local == dataName {
				dataName = ""
			}
		case xml.CharData:
			text := string(node)
			if section == "EventData" && dataName != "" {
				if _, ok := fields[dataName]; ok {
					return nil, errors.New("ambiguous audit field")
				}
				fields[dataName] = strings.TrimSpace(text)
				continue
			}
			if section != "System" || dataName == "" {
				continue
			}
			value := strings.TrimSpace(text)
			if value == "" {
				continue
			}
			switch dataName {
			case "EventID":
				var id int
				if _, scanErr := fmt.Sscan(value, &id); scanErr != nil || id < 1 || id > 65535 {
					return nil, errors.New("event identity invalid")
				}
				record.ID = id
				haveID = true
			case "EventRecordID":
				if !decimalID(value) {
					return nil, errors.New("event identity invalid")
				}
				record.RecordID = value
				haveRecord = true
			case "Channel":
				record.Channel = value
				haveChannel = true
			case "Computer":
				record.Computer = value
				haveComputer = true
			case "Keywords":
				fields["Keywords"] = value
			}
		}
	}
	if !haveID || !haveRecord || !haveChannel || !haveComputer || !haveTime {
		return nil, errors.New("missing event metadata")
	}
	if record.Channel != "Security" || !strings.EqualFold(record.Computer, expectedComputer) {
		return nil, errors.New("foreign event source")
	}
	if record.Provider != securityProvider {
		return nil, errors.New("invalid audit provider")
	}
	if record.ID != 4688 && record.ID != 5061 {
		return nil, errors.New("unexpected security event")
	}
	record.Fields = fields
	return &record, nil
}

func decimalID(value string) bool {
	if value == "" || (len(value) > 1 && value[0] == '0') {
		return false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func attr(node xml.StartElement, name string) string {
	for _, item := range node.Attr {
		if item.Name.Local == name {
			return strings.TrimSpace(item.Value)
		}
	}
	return ""
}

func normalizeProvider(guid string) string {
	guid = strings.ToLower(strings.TrimSpace(guid))
	guid = strings.Trim(guid, "{}")
	if guid == "" {
		return ""
	}
	return "{" + guid + "}"
}

func fileTimeHex(stamp string) (string, error) {
	when, err := time.Parse(time.RFC3339Nano, stamp)
	if err != nil {
		return "", errors.New("event time invalid")
	}
	// A Go duration cannot represent 1601 through the present, so count 100 ns ticks from Unix time.
	when = when.UTC()
	const filetimeEpochSeconds = int64(11644473600)
	seconds := when.Unix()
	if seconds < -filetimeEpochSeconds {
		return "", errors.New("event time invalid")
	}
	ticks := (seconds+filetimeEpochSeconds)*10_000_000 + int64(when.Nanosecond())/100
	if ticks <= 0 {
		return "", errors.New("event time invalid")
	}
	return fmt.Sprintf("%016x", uint64(ticks)), nil
}

func marshalDelivery(bookmark, raw string, record *securityRecord) ([]byte, error) {
	if bookmark == "" || (record == nil && raw != "") || (record != nil && raw == "") {
		return nil, errors.New("delivery identity invalid")
	}
	return json.Marshal(securityDelivery{Bookmark: bookmark, RawXML: raw, Record: record})
}

func bookmarkRecordID(baseline string) (string, error) {
	if baseline == "" || len(baseline) > 65536 || !strings.Contains(baseline, "<BookmarkList") {
		return "", errors.New("security bookmark required")
	}
	dec := xml.NewDecoder(strings.NewReader(baseline))
	var found string
	for {
		token, err := dec.Token()
		if err != nil {
			if err.Error() == "EOF" {
				break
			}
			return "", errors.New("security bookmark invalid")
		}
		start, ok := token.(xml.StartElement)
		if !ok || start.Name.Local != "Bookmark" {
			continue
		}
		if !strings.EqualFold(attr(start, "Channel"), "Security") {
			continue
		}
		id := attr(start, "RecordId")
		if !decimalID(id) || found != "" {
			return "", errors.New("security bookmark invalid")
		}
		found = id
	}
	if found == "" {
		return "", errors.New("security bookmark invalid")
	}
	return found, nil
}
