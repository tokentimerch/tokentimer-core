package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

type processView struct {
	PID             int    `json:"Pid"`
	CreatedFiletime string `json:"CreatedFiletime"`
	SID             string `json:"Sid"`
	ImageSHA256     string `json:"ImageSha256"`
	FiletimeHex     string `json:"-"`
	ParentPID       int    `json:"-"`
	Image           string `json:"-"`
}

type processHold interface {
	Identity() (processView, error)
	Wait(ctx context.Context) (string, error)
	Close()
}

type inspector interface {
	Inspect(pid int) (processView, error)
	Hold(pid int) (processHold, error)
}

func writeLine(out io.Writer, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "%s\n", raw)
	return err
}

func readLine(in *bufio.Reader) (map[string]any, json.RawMessage, error) {
	line, err := in.ReadBytes('\n')
	if err != nil {
		return nil, nil, err
	}
	line = line[:len(line)-1]
	var fields map[string]any
	if err = json.Unmarshal(line, &fields); err != nil {
		return nil, nil, errors.New("etw command invalid")
	}
	return fields, json.RawMessage(append([]byte(nil), line...)), nil
}

func serveProcessTrace(ctx context.Context, conn io.ReadWriteCloser, key ed25519.PrivateKey, anchor traceAnchor, finalize func(lossFileTime string) ([]byte, error)) error {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		fields, raw, err := readLine(reader)
		if err != nil {
			return err
		}
		kind, _ := fields["kind"].(string)
		nonce, _ := fields["nonce"].(string)
		binding := json.RawMessage(mustRaw(raw, "binding"))
		switch kind {
		case "arm":
			frame, err := signTrace("arm", binding, nonce, anchor, key, nil, "")
			if err != nil {
				return err
			}
			if err = writeLine(conn, frame); err != nil {
				return err
			}
		case "final":
			lossFileTime, _ := fields["lossFileTime"].(string)
			if finalize == nil {
				return errors.New("original ETW final window is not yet observed")
			}
			window, err := finalize(lossFileTime)
			if err != nil {
				return err
			}
			frame, err := signTrace("final", binding, nonce, anchor, key, window, lossFileTime)
			if err != nil {
				return err
			}
			if err = writeLine(conn, frame); err != nil {
				return err
			}
			return nil
		default:
			return errors.New("unexpected process trace command")
		}
	}
}

func serveLoss(ctx context.Context, conn io.ReadWriteCloser, inspect inspector) error {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	var boundPID int
	var boundCreated string
	var armRequest map[string]any
	for {
		fields, _, err := readLine(reader)
		if err != nil {
			return err
		}
		kind, _ := fields["kind"].(string)
		switch kind {
		case "bindLoss":
			pid, pidOK := whole(fields["pid"])
			parent, parentOK := whole(fields["brokerPid"])
			created, _ := fields["createdFileTime"].(string)
			if !pidOK || !parentOK || parent == pid || created == "" {
				return errors.New("original process PID differs")
			}
			view, err := inspect.Inspect(pid)
			if err != nil || view.PID != pid {
				return errors.New("original process PID differs")
			}
			if view.FiletimeHex != created {
				return errors.New("original process creation FILETIME differs")
			}
			if view.ParentPID != parent {
				return errors.New("original audit reader broker PID differs")
			}
			fields["kind"] = "bound"
			if err = writeLine(conn, fields); err != nil {
				return err
			}
			boundPID = pid
			boundCreated = created
		case "arm":
			if boundPID == 0 || boundCreated == "" {
				return errors.New("original reader process identity required before arming loss")
			}
			// Hold the verified process before announcing armed, so its exit remains observable.
			hold, err := inspect.Hold(boundPID)
			if err != nil {
				return err
			}
			view, err := hold.Identity()
			if err != nil || view.PID != boundPID || view.FiletimeHex != boundCreated {
				hold.Close()
				return errors.New("original process PID differs")
			}
			fields["kind"] = "armed"
			armRequest = fields
			if err = writeLine(conn, fields); err != nil {
				hold.Close()
				return err
			}
			fileTime, err := hold.Wait(ctx)
			if err != nil {
				return err
			}
			armRequest["kind"] = "exited"
			armRequest["lossFileTime"] = fileTime
			return writeLine(conn, armRequest)
		default:
			return errors.New("unexpected loss command")
		}
	}
}

func whole(value any) (int, bool) {
	number, ok := value.(float64)
	if !ok || number <= 0 || number != float64(int(number)) {
		return 0, false
	}
	return int(number), true
}

func mustRaw(object json.RawMessage, key string) json.RawMessage {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(object, &fields); err != nil {
		return nil
	}
	return fields[key]
}
