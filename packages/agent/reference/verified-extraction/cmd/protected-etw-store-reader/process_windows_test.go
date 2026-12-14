//go:build windows && !etwprotocol

package main

import (
	"os"
	"testing"
)

func TestCurrentProcessIdentity(t *testing.T) {
	view, err := currentProcess()
	if err != nil {
		t.Fatal(err)
	}
	if view.PID != os.Getpid() || len(view.CreatedFiletime) < 15 || view.SID == "" || len(view.ImageSHA256) != 64 || view.ParentPID <= 0 {
		t.Fatalf("%+v", view)
	}
}
