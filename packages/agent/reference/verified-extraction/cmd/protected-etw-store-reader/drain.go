package main

import (
	"context"
	"errors"
	"time"
)

const realtimeNoPerCPU = 0x10000100

type drainSample struct {
	FlushDone bool
	Seen      bool
	Busy      bool
	Events    int
}

type traceHealth struct {
	Mode                uint32
	EventsLost          uint32
	LogBuffersLost      uint32
	RealTimeBuffersLost uint32
}

// terminalSource is the original ETW session at its terminal cut.
// stopOriginal must be a controlled stop, not CloseTrace.
type terminalSource interface {
	stopOriginal() (traceHealth, error)
	awaitDelivery(ctx context.Context) error
	delivered() ([]startupEvent, bool)
}

// waitForDrain reports the flush callback signal. A callback that started
// before the flush, or the first buffer after it, can satisfy it while later
// events are still outstanding.
func waitForDrain(ctx context.Context, sample func() drainSample, wake <-chan struct{}) (int, error) {
	if wake == nil {
		wake = make(chan struct{})
	}
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		current := sample()
		if current.FlushDone && current.Seen && !current.Busy {
			return current.Events, nil
		}
		select {
		case <-ctx.Done():
			return 0, errors.New("original ETW drain was not observed")
		case <-wake:
		case <-ticker.C:
		}
	}
}

func terminalStatsOK(health traceHealth) bool {
	return health.EventsLost == 0 && health.LogBuffersLost == 0 && health.RealTimeBuffersLost == 0 && health.Mode&realtimeNoPerCPU == realtimeNoPerCPU
}

// terminalWindow returns the frozen event list only after the original session
// has stopped and ProcessTrace has returned success. It does not sign.
func terminalWindow(ctx context.Context, anchor traceAnchor, source terminalSource) ([]byte, error) {
	if source == nil || ctx.Err() != nil {
		return nil, errors.New("original ETW drain was not observed")
	}
	health, err := source.stopOriginal()
	if err != nil {
		return nil, err
	}
	if err = source.awaitDelivery(ctx); err != nil {
		return nil, err
	}
	if !terminalStatsOK(health) {
		return nil, errors.New("original ETW capture reported loss")
	}
	events, failed := source.delivered()
	if failed {
		return nil, errors.New("original ETW final window is incomplete")
	}
	return buildFinalWindow(anchor, events)
}
