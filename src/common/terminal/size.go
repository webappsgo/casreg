package terminal

import (
	"context"
	"os"
	"sync/atomic"

	"golang.org/x/term"
)

type Size struct {
	Width  int
	Height int
}

var currentSize atomic.Pointer[Size]

func CurrentSize() Size {
	if size := currentSize.Load(); size != nil {
		return *size
	}
	return Size{}
}

func StartResizeWatcher(ctx context.Context) (Size, error) {
	size, err := refreshSize()
	go watchTerminalSize(ctx)
	return size, err
}

func refreshSize() (Size, error) {
	width, height, err := term.GetSize(int(os.Stdout.Fd()))
	if err != nil {
		return CurrentSize(), err
	}
	size := Size{Width: width, Height: height}
	currentSize.Store(&size)
	return size, nil
}
