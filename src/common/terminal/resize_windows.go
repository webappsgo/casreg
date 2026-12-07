//go:build windows

package terminal

import (
	"context"
	"time"
)

func watchTerminalSize(ctx context.Context) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	last := CurrentSize()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			size, err := refreshSize()
			if err == nil && size != last {
				last = size
			}
		}
	}
}
