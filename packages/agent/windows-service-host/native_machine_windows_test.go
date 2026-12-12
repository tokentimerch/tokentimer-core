//go:build windows

package main

import (
	"debug/pe"
	"errors"
	"testing"
)

func TestNativeWindowsAMD64(t *testing.T) {
	for _, tc := range []struct {
		name                          string
		arch                          string
		processMachine, nativeMachine uint16
		err                           error
		want                          bool
	}{
		{name: "native", arch: "amd64", nativeMachine: pe.IMAGE_FILE_MACHINE_AMD64, want: true},
		{name: "native ARM64", arch: "arm64", nativeMachine: pe.IMAGE_FILE_MACHINE_ARM64},
		{name: "emulated AMD64", arch: "amd64", processMachine: pe.IMAGE_FILE_MACHINE_AMD64, nativeMachine: pe.IMAGE_FILE_MACHINE_ARM64},
		{name: "ARM64 host without process classification", arch: "amd64", nativeMachine: pe.IMAGE_FILE_MACHINE_ARM64},
		{name: "guest on AMD64", arch: "amd64", processMachine: pe.IMAGE_FILE_MACHINE_I386, nativeMachine: pe.IMAGE_FILE_MACHINE_AMD64},
		{name: "unknown host", arch: "amd64"},
		{name: "API unavailable", arch: "amd64", nativeMachine: pe.IMAGE_FILE_MACHINE_AMD64, err: errors.New("unavailable")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isNativeWindowsAMD64(tc.arch, tc.processMachine, tc.nativeMachine, tc.err); got != tc.want {
				t.Fatalf("native AMD64 eligibility = %v, want %v", got, tc.want)
			}
		})
	}
}
