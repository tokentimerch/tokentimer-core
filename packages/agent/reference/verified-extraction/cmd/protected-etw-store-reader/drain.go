package main

import (
	"context"
	"errors"
	"time"
)

type drainSample struct {
	FlushDone bool
	Seen      bool
	Busy      bool
	Events    int
}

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
