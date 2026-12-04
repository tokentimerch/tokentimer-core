//go:build windows

package main

import (
	"debug/pe"
	"runtime"

	"golang.org/x/sys/windows"
)

func isNativeWindowsAMD64(arch string, processMachine, nativeMachine uint16, err error) bool {
	return err == nil && arch == "amd64" &&
		processMachine == pe.IMAGE_FILE_MACHINE_UNKNOWN && nativeMachine == pe.IMAGE_FILE_MACHINE_AMD64
}

func probeNativeWindowsAMD64() bool {
	var processMachine, nativeMachine uint16
	err := windows.IsWow64Process2(windows.CurrentProcess(), &processMachine, &nativeMachine)
	return isNativeWindowsAMD64(runtime.GOARCH, processMachine, nativeMachine, err)
}
