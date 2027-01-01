package store

import (
	"context"
	"testing"
	"time"
)

func TestRetainWaitsADayThenForgets(t *testing.T) {
	st := open(t)
	save(t, st, "gone", "a", time.Now().Add(-100*time.Hour).Unix(), "app")
	save(t, st, "current", "a", time.Now().Unix(), "app")
	count := func() int {
		list, err := st.Summaries(t.Context(), "")
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		st.retain(ctx, 50*time.Hour, 300*time.Millisecond, 20*time.Millisecond)
		close(done)
	}()
	time.Sleep(100 * time.Millisecond)
	if n := count(); n != 2 {
		t.Errorf("%d devices before the grace period ended, want both", n)
	}
	for deadline := time.Now().Add(10 * time.Second); count() != 1; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the device that stopped reporting was not forgotten")
		}
	}
	// Later sweeps run too, not only the first.
	save(t, st, "gone-too", "a", time.Now().Add(-100*time.Hour).Unix(), "app")
	for deadline := time.Now().Add(10 * time.Second); count() != 1; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the second sweep did not run")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Retain did not stop with its context")
	}
}
