//go:build windows

package app

import "os"

func validateUpdateLifecycleDirectory(os.FileInfo) error { return nil }

func validateUpdateLifecycleOwner(os.FileInfo) error { return nil }
