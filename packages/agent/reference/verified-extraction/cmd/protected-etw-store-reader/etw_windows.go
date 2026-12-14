//go:build windows && !etwprotocol

package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wnodeTracedGUID       = 0x00020000
	eventTraceQuery       = 0
	eventTraceStop        = 1
	eventTraceFlush       = 3
	tracePropertiesLength = 120
	// Process starts are published with the analytic channel bit and the process keyword.
	kernelProcessKeyword = 0x8000000000000010
)

var kernelProcessGUID = windows.GUID{
	Data1: 0x22fb2cd6,
	Data2: 0x0e7b,
	Data3: 0x422b,
	Data4: [8]byte{0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16},
}

var (
	advapi             = windows.NewLazySystemDLL("advapi32.dll")
	tdh                = windows.NewLazySystemDLL("tdh.dll")
	startTraceW        = advapi.NewProc("StartTraceW")
	controlTraceW      = advapi.NewProc("ControlTraceW")
	enableTraceEx2     = advapi.NewProc("EnableTraceEx2")
	openTraceW         = advapi.NewProc("OpenTraceW")
	processTraceProc   = advapi.NewProc("ProcessTrace")
	closeTrace         = advapi.NewProc("CloseTrace")
	tdhGetPropertySize = tdh.NewProc("TdhGetPropertySize")
	tdhGetProperty     = tdh.NewProc("TdhGetProperty")
	traceCallbackOnce  sync.Once
	traceCallback      uintptr
	activeSession      *etwSession
)

type eventTraceHeader struct {
	Size           uint16
	FieldTypeFlags uint16
	Version        uint32
	ThreadID       uint32
	ProcessID      uint32
	TimeStamp      int64
	Guid           windows.GUID
	ProcessorTime  uint64
}

type eventTrace struct {
	Header           eventTraceHeader
	InstanceID       uint32
	ParentInstanceID uint32
	ParentGuid       windows.GUID
	MofData          uintptr
	MofLength        uint32
	ClientContext    uint32
}

type traceLogfileHeader struct {
	BufferSize         uint32
	Version            uint32
	ProviderVersion    uint32
	NumberOfProcessors uint32
	EndTime            int64
	TimerResolution    uint32
	MaximumFileSize    uint32
	LogFileMode        uint32
	BuffersWritten     uint32
	LogInstanceGuid    windows.GUID
	LoggerName         uintptr
	LogFileName        uintptr
	TimeZone           [172]byte
	BootTime           int64
	PerfFreq           int64
	StartTime          int64
	ReservedFlags      uint32
	BuffersLost        uint32
}

type eventTraceLogfile struct {
	LogFileName      *uint16
	LoggerName       *uint16
	CurrentTime      int64
	BuffersRead      uint32
	ProcessTraceMode uint32
	CurrentEvent     eventTrace
	LogfileHeader    traceLogfileHeader
	BufferCallback   uintptr
	BufferSize       uint32
	Filled           uint32
	EventsLost       uint32
	EventCallback    uintptr
	IsKernelTrace    uint32
	Context          uintptr
}

type etwSession struct {
	name             []uint16
	guid             windows.GUID
	id               string
	handle           uint64
	trace            uint64
	logfile          eventTraceLogfile
	computer         string
	pin              runtime.Pinner
	mu               sync.Mutex
	events           []startupEvent
	failed           bool
	callbackBusy     bool
	flushGeneration  uint64
	flushCompleted   uint64
	seenFlush        uint64
	notify           chan struct{}
	processDone      chan struct{}
	processStatus    error
	processSet       bool
	processAfterStop bool
	stopping         bool
	stopped          bool
	terminalReady    bool
	terminal         traceHealth
}

func callbackPtr() uintptr {
	traceCallbackOnce.Do(func() {
		traceCallback = windows.NewCallback(eventThunk)
	})
	return traceCallback
}

var bufferCallback uintptr
var bufferCallbackOnce sync.Once

func bufferCallbackPtr() uintptr {
	bufferCallbackOnce.Do(func() {
		bufferCallback = windows.NewCallback(bufferThunk)
	})
	return bufferCallback
}

func bufferThunk(logfile uintptr) uintptr {
	defer func() { _ = recover() }()
	if session := activeSession; session != nil && logfile != 0 {
		session.noteBuffer()
	}
	return 1
}

func eventThunk(record uintptr) uintptr {
	defer func() { _ = recover() }()
	if session := activeSession; session != nil && record != 0 {
		session.observe(record)
	}
	return 0
}

func layoutOK() bool {
	return unsafe.Sizeof(eventTraceHeader{}) == 48 &&
		unsafe.Sizeof(eventTrace{}) == 88 &&
		unsafe.Sizeof(traceLogfileHeader{}) == 280 &&
		unsafe.Sizeof(eventTraceLogfile{}) == 448
}

func openEtwSession(sessionName, computer string) (*etwSession, error) {
	if !layoutOK() {
		return nil, syscall.EINVAL
	}
	encoded, err := windows.UTF16FromString(sessionName)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(uint16Bytes(encoded))
	guid := windows.GUID{Data1: binary.LittleEndian.Uint32(sum[:4]), Data2: 0x4e54, Data3: 0x4757, Data4: [8]byte{0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}}
	session := &etwSession{name: encoded, guid: guid, id: formatGUID(guid), computer: computer, notify: make(chan struct{}, 1)}
	if err = session.start(); err != nil {
		return nil, err
	}
	if err = session.readIdentity(); err != nil {
		session.stop()
		return nil, err
	}
	if err = session.enable(); err != nil {
		session.stop()
		return nil, err
	}
	if err = session.consume(); err != nil {
		session.stop()
		return nil, err
	}
	return session, nil
}

func (session *etwSession) properties() []byte {
	buffer := make([]byte, tracePropertiesLength+len(session.name)*2)
	binary.LittleEndian.PutUint32(buffer[0:], uint32(len(buffer)))
	binary.LittleEndian.PutUint32(buffer[40:], 1)
	binary.LittleEndian.PutUint32(buffer[44:], wnodeTracedGUID)
	copy(buffer[24:], (*[16]byte)(unsafe.Pointer(&session.guid))[:])
	binary.LittleEndian.PutUint32(buffer[48:], 64)
	binary.LittleEndian.PutUint32(buffer[52:], 4)
	binary.LittleEndian.PutUint32(buffer[56:], 32)
	binary.LittleEndian.PutUint32(buffer[64:], realtimeNoPerCPU)
	binary.LittleEndian.PutUint32(buffer[116:], tracePropertiesLength)
	for i, value := range session.name {
		binary.LittleEndian.PutUint16(buffer[tracePropertiesLength+i*2:], value)
	}
	return buffer
}

func uint16Bytes(value []uint16) []byte {
	raw := make([]byte, len(value)*2)
	for i, unit := range value {
		binary.LittleEndian.PutUint16(raw[i*2:], unit)
	}
	return raw
}

func formatGUID(guid windows.GUID) string {
	return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x", guid.Data1, guid.Data2, guid.Data3,
		guid.Data4[0], guid.Data4[1], guid.Data4[2], guid.Data4[3], guid.Data4[4], guid.Data4[5], guid.Data4[6], guid.Data4[7])
}

func (session *etwSession) start() error {
	buffer := session.properties()
	call := func() syscall.Errno {
		var handle uint64
		status, _, _ := startTraceW.Call(uintptr(unsafe.Pointer(&handle)), uintptr(unsafe.Pointer(&session.name[0])), uintptr(unsafe.Pointer(&buffer[0])))
		if status == 0 {
			session.handle = handle
		}
		return syscall.Errno(status)
	}
	err := call()
	if err == syscall.Errno(183) {
		_, _, _ = controlTraceW.Call(0, uintptr(unsafe.Pointer(&session.name[0])), uintptr(unsafe.Pointer(&buffer[0])), eventTraceStop)
		buffer = session.properties()
		err = call()
	}
	if err != 0 {
		return err
	}
	return nil
}

func (session *etwSession) readIdentity() error {
	buffer := session.properties()
	status, _, _ := controlTraceW.Call(uintptr(session.handle), 0, uintptr(unsafe.Pointer(&buffer[0])), eventTraceQuery)
	if status != 0 {
		return syscall.Errno(status)
	}
	if binary.LittleEndian.Uint32(buffer[64:])&realtimeNoPerCPU != realtimeNoPerCPU {
		return syscall.EINVAL
	}
	var guid windows.GUID
	copy((*[16]byte)(unsafe.Pointer(&guid))[:], buffer[24:40])
	if guid == (windows.GUID{}) {
		return nil
	}
	session.guid = guid
	session.id = formatGUID(guid)
	return nil
}

func (session *etwSession) enable() error {
	status, _, _ := enableTraceEx2.Call(uintptr(session.handle), uintptr(unsafe.Pointer(&kernelProcessGUID)), 1, 0, kernelProcessKeyword, 0, 0, 0)
	if status != 0 {
		return syscall.Errno(status)
	}
	return nil
}

func (session *etwSession) consume() error {
	session.pin.Pin(session)
	session.pin.Pin(&session.name[0])
	session.logfile.LoggerName = &session.name[0]
	session.logfile.ProcessTraceMode = realtimeNoPerCPU
	session.logfile.EventCallback = callbackPtr()
	session.logfile.BufferCallback = bufferCallbackPtr()
	activeSession = session
	handle, _, err := openTraceW.Call(uintptr(unsafe.Pointer(&session.logfile)))
	if handle == ^uintptr(0) {
		activeSession = nil
		if err != nil {
			return err
		}
		return syscall.EINVAL
	}
	session.trace = uint64(handle)
	session.processDone = make(chan struct{})
	go func() {
		status, _, _ := processTraceProc.Call(uintptr(unsafe.Pointer(&session.trace)), 1, 0, 0)
		session.mu.Lock()
		session.processSet = true
		// A zero status is success only when it follows the stop of this session.
		session.processAfterStop = session.stopping || session.stopped
		if status != 0 {
			session.processStatus = syscall.Errno(status)
		}
		session.mu.Unlock()
		close(session.processDone)
	}()
	select {
	case <-session.processDone:
		activeSession = nil
		session.mu.Lock()
		status := session.processStatus
		session.mu.Unlock()
		if status == nil {
			return errors.New("original ETW drain was not observed")
		}
		return status
	case <-time.After(200 * time.Millisecond):
		return nil
	}
}

func (session *etwSession) flush() error {
	session.mu.Lock()
	session.flushGeneration++
	generation := session.flushGeneration
	session.mu.Unlock()
	buffer := session.properties()
	status, _, _ := controlTraceW.Call(uintptr(session.handle), 0, uintptr(unsafe.Pointer(&buffer[0])), eventTraceFlush)
	if status != 0 {
		return syscall.Errno(status)
	}
	session.mu.Lock()
	if session.flushGeneration == generation {
		session.flushCompleted = generation
	}
	session.mu.Unlock()
	select {
	case session.notify <- struct{}{}:
	default:
	}
	return nil
}

func (session *etwSession) noteBuffer() {
	session.mu.Lock()
	if session.flushGeneration > 0 {
		session.seenFlush = session.flushGeneration
	}
	session.mu.Unlock()
	select {
	case session.notify <- struct{}{}:
	default:
	}
}

func (session *etwSession) drainSample() drainSample {
	session.mu.Lock()
	defer session.mu.Unlock()
	generation := session.flushGeneration
	return drainSample{
		FlushDone: generation > 0 && session.flushCompleted == generation,
		Seen:      generation > 0 && session.seenFlush == generation,
		Busy:      session.callbackBusy,
		Events:    len(session.events),
	}
}

func healthFromProperties(buffer []byte) traceHealth {
	return traceHealth{
		Mode:                binary.LittleEndian.Uint32(buffer[64:]),
		EventsLost:          binary.LittleEndian.Uint32(buffer[88:]),
		LogBuffersLost:      binary.LittleEndian.Uint32(buffer[96:]),
		RealTimeBuffersLost: binary.LittleEndian.Uint32(buffer[100:]),
	}
}

func (session *etwSession) query() (traceHealth, error) {
	session.mu.Lock()
	if session.stopped {
		health := session.terminal
		ready := session.terminalReady
		session.mu.Unlock()
		if !ready {
			return traceHealth{}, errors.New("original ETW capture reported loss")
		}
		// The stopped session handle is not an active-session handle.
		return health, nil
	}
	handle := session.handle
	session.mu.Unlock()
	if handle == 0 {
		return traceHealth{}, errors.New("original ETW capture reported loss")
	}
	buffer := session.properties()
	status, _, _ := controlTraceW.Call(uintptr(handle), 0, uintptr(unsafe.Pointer(&buffer[0])), eventTraceQuery)
	if status != 0 {
		return traceHealth{}, syscall.Errno(status)
	}
	return healthFromProperties(buffer), nil
}

func (session *etwSession) stopOriginal() (traceHealth, error) {
	session.mu.Lock()
	if session.stopped || session.handle == 0 || session.processSet {
		session.mu.Unlock()
		return traceHealth{}, errors.New("original ETW drain was not observed")
	}
	session.stopping = true
	handle := session.handle
	session.mu.Unlock()
	// Stopping flushes this session. CloseTrace would cancel ProcessTrace instead.
	buffer := session.properties()
	status, _, _ := controlTraceW.Call(uintptr(handle), 0, uintptr(unsafe.Pointer(&buffer[0])), eventTraceStop)
	if status != 0 {
		return traceHealth{}, errors.New("original ETW drain was not observed")
	}
	health := healthFromProperties(buffer)
	session.mu.Lock()
	session.terminal = health
	session.terminalReady = true
	session.stopped = true
	session.handle = 0
	session.mu.Unlock()
	return health, nil
}

func (session *etwSession) awaitDelivery(ctx context.Context) error {
	session.mu.Lock()
	if !session.stopped || !session.terminalReady || session.processDone == nil {
		session.mu.Unlock()
		return errors.New("original ETW drain was not observed")
	}
	session.mu.Unlock()
	select {
	case <-ctx.Done():
		return errors.New("original ETW drain was not observed")
	case <-session.processDone:
	}
	session.mu.Lock()
	defer session.mu.Unlock()
	if !session.processAfterStop || session.processStatus != nil {
		return errors.New("original ETW drain was not observed")
	}
	return nil
}

func (session *etwSession) delivered() ([]startupEvent, bool) {
	session.mu.Lock()
	defer session.mu.Unlock()
	return append([]startupEvent(nil), session.events...), session.failed
}

func (session *etwSession) processFinished() bool {
	if session.processDone == nil {
		return false
	}
	select {
	case <-session.processDone:
		return true
	default:
		return false
	}
}

func (session *etwSession) stop() {
	if session == nil {
		return
	}
	// CloseTrace only releases or cancels the consumer. It is not a completed collection.
	finished := session.processFinished()
	if !finished && session.trace != 0 {
		_, _, _ = closeTrace.Call(uintptr(session.trace))
	}
	if !finished && session.processDone != nil {
		select {
		case <-session.processDone:
		case <-time.After(time.Second):
		}
	}
	if finished && session.trace != 0 {
		_, _, _ = closeTrace.Call(uintptr(session.trace))
	}
	session.trace = 0
	if activeSession == session {
		activeSession = nil
	}
	session.pin.Unpin()
	session.mu.Lock()
	handle := session.handle
	alreadyStopped := session.stopped
	session.handle = 0
	session.mu.Unlock()
	if handle != 0 && !alreadyStopped {
		buffer := session.properties()
		_, _, _ = controlTraceW.Call(uintptr(handle), 0, uintptr(unsafe.Pointer(&buffer[0])), eventTraceStop)
	}
}

var _ terminalSource = (*etwSession)(nil)

func (session *etwSession) observe(record uintptr) {
	session.mu.Lock()
	session.callbackBusy = true
	session.mu.Unlock()
	defer func() {
		session.mu.Lock()
		if session.flushGeneration > 0 {
			session.seenFlush = session.flushGeneration
		}
		session.callbackBusy = false
		session.mu.Unlock()
		select {
		case session.notify <- struct{}{}:
		default:
		}
	}()
	provider := *(*windows.GUID)(unsafe.Pointer(record + 24))
	if provider != kernelProcessGUID {
		return
	}
	if *(*uint16)(unsafe.Pointer(record + 40)) != 1 {
		return
	}
	version := *(*byte)(unsafe.Pointer(record + 42))
	event, ok := decodeProcessStart(record, session.computer, version)
	session.mu.Lock()
	if !ok {
		session.failed = true
	} else {
		session.events = append(session.events, event)
	}
	session.mu.Unlock()
}

func (session *etwSession) match(pid, parent int, created, image string) (startupEvent, bool) {
	session.mu.Lock()
	defer session.mu.Unlock()
	for index, event := range session.events {
		if event.Fields.ProcessSequence == "" || event.Fields.ParentProcessSequence == "" {
			continue
		}
		if event.Fields.PID == pid && event.Fields.ParentPID == parent && event.Fields.CreatedFileTime == created && strings.EqualFold(event.Fields.Image, image) {
			event.RecordID = strconv.Itoa(index + 1)
			return event, true
		}
	}
	return startupEvent{}, false
}

func decodeProcessStart(record uintptr, computer string, version byte) (startupEvent, bool) {
	pid, ok := uint32Property(record, "ProcessID")
	if !ok {
		return startupEvent{}, false
	}
	parent, ok := uint32Property(record, "ParentProcessID")
	if !ok {
		return startupEvent{}, false
	}
	created, ok := filetimeProperty(record, "CreateTime")
	if !ok {
		return startupEvent{}, false
	}
	image, ok := stringProperty(record, "ImageName")
	if !ok || image == "" {
		return startupEvent{}, false
	}
	var sequenceText, parentSequenceText string
	if version >= 3 {
		sequence, ok := uint64Property(record, "ProcessSequenceNumber")
		if !ok || sequence == 0 {
			return startupEvent{}, false
		}
		parentSequence, ok := uint64Property(record, "ParentProcessSequenceNumber")
		if !ok || parentSequence == 0 {
			return startupEvent{}, false
		}
		sequenceText = strconv.FormatUint(sequence, 10)
		parentSequenceText = strconv.FormatUint(parentSequence, 10)
	}
	return startupEvent{
		Provider: "{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}",
		Computer: computer,
		ID:       1,
		Fields: startupFields{
			CreatedFileTime: created, Image: image, ParentPID: int(parent),
			ParentProcessSequence: parentSequenceText, PID: int(pid), ProcessSequence: sequenceText,
		},
	}, true
}

type propertyDescriptor struct {
	name     uint64
	index    uint32
	reserved uint32
}

func propertyBytes(record uintptr, name string) ([]byte, bool) {
	encoded, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, false
	}
	desc := propertyDescriptor{name: uint64(uintptr(unsafe.Pointer(encoded)))}
	var size uint32
	status, _, _ := tdhGetPropertySize.Call(record, 0, 0, 1, uintptr(unsafe.Pointer(&desc)), uintptr(unsafe.Pointer(&size)))
	if status != 0 || size == 0 || size > 4096 {
		return nil, false
	}
	buf := make([]byte, size)
	status, _, _ = tdhGetProperty.Call(record, 0, 0, 1, uintptr(unsafe.Pointer(&desc)), uintptr(size), uintptr(unsafe.Pointer(&buf[0])))
	if status != 0 {
		return nil, false
	}
	return buf, true
}

func uint32Property(record uintptr, name string) (uint32, bool) {
	buf, ok := propertyBytes(record, name)
	if !ok || len(buf) < 4 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(buf), true
}

func uint64Property(record uintptr, name string) (uint64, bool) {
	buf, ok := propertyBytes(record, name)
	if !ok || len(buf) < 8 {
		return 0, false
	}
	return binary.LittleEndian.Uint64(buf), true
}

func filetimeProperty(record uintptr, name string) (string, bool) {
	value, ok := uint64Property(record, name)
	if !ok {
		return "", false
	}
	return hexFixed(value), true
}

func stringProperty(record uintptr, name string) (string, bool) {
	buf, ok := propertyBytes(record, name)
	if !ok || len(buf) < 2 {
		return "", false
	}
	units := make([]uint16, 0, len(buf)/2)
	for i := 0; i+1 < len(buf); i += 2 {
		value := binary.LittleEndian.Uint16(buf[i:])
		if value == 0 {
			break
		}
		units = append(units, value)
	}
	return string(utf16.Decode(units)), len(units) > 0
}
