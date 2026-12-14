//go:build reviewedrecoveryexperiment

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestStoreWitnessRefusesUnframedOrUnapprovedInput(t *testing.T) {
	for _, fixture := range []string{"", `{"execute":"anything"}`, `{"archive":"relative.tgz"}`, `{}` + `{}`} {
		var output bytes.Buffer
		if err := run(strings.NewReader(fixture+"\n"), &output); err == nil || output.Len() != 0 {
			t.Fatal("unapproved input reached arming")
		}
	}
}
