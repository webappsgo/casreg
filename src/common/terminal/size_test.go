package terminal

import "testing"

func TestCurrentSizeReturnsLatestSnapshot(t *testing.T) {
	previous := currentSize.Load()
	t.Cleanup(func() { currentSize.Store(previous) })
	want := Size{Width: 132, Height: 43}
	currentSize.Store(&want)
	if got := CurrentSize(); got != want {
		t.Fatalf("current terminal size = %#v, want %#v", got, want)
	}
}
