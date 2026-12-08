//go:build windows && !etwprotocol

package main

import (
	"testing"
	"unsafe"
)

func TestEtwStructLayout(t *testing.T) {
	if layoutOK() {
		return
	}
	t.Fatalf("header %d event %d logfile %d session %d", unsafe.Sizeof(eventTraceHeader{}), unsafe.Sizeof(eventTrace{}), unsafe.Sizeof(traceLogfileHeader{}), unsafe.Sizeof(eventTraceLogfile{}))
}
