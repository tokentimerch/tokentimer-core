package main

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestDrainWaitsForDeliveryAfter100ms(t *testing.T) {
	var mu sync.Mutex
	current := drainSample{FlushDone: true}
	wake := make(chan struct{}, 1)
	go func() {
		time.Sleep(150 * time.Millisecond)
		mu.Lock()
		current.Busy = true
		current.Events = 1
		mu.Unlock()
		time.Sleep(30 * time.Millisecond)
		mu.Lock()
		current.Busy = false
		current.Seen = true
		mu.Unlock()
		wake <- struct{}{}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	started := time.Now()
	count, err := waitForDrain(ctx, func() drainSample {
		mu.Lock()
		defer mu.Unlock()
		return current
	}, wake)
	if err != nil || count != 1 || time.Since(started) < 150*time.Millisecond {
		t.Fatalf("count %d err %v after %s", count, err, time.Since(started))
	}
}
