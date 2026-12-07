package storage

import (
	"fmt"
	"os"
	"strings"
)

func verifyNFSExport(server, mountPath string) error {
	contents, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return fmt.Errorf("inspect NFS mounts: %w", err)
	}
	wantSource := strings.TrimSuffix(server, "/")
	for _, line := range strings.Split(string(contents), "\n") {
		mount, source, ok := nfsMountFields(line)
		if ok && mount == mountPath && source == wantSource {
			return nil
		}
	}
	return fmt.Errorf("configured NFS export is not mounted at the configured path")
}

func nfsMountFields(line string) (string, string, bool) {
	parts := strings.SplitN(line, " - ", 2)
	if len(parts) != 2 {
		return "", "", false
	}
	left, right := strings.Fields(parts[0]), strings.Fields(parts[1])
	if len(left) < 5 || len(right) < 2 || !strings.HasPrefix(right[0], "nfs") {
		return "", "", false
	}
	return unescapeMountField(left[4]), right[1], true
}

func unescapeMountField(value string) string {
	for _, escaped := range []struct{ from, to string }{{"\\040", " "}, {"\\011", "\t"}, {"\\012", "\n"}, {"\\134", "\\"}} {
		value = strings.ReplaceAll(value, escaped.from, escaped.to)
	}
	return value
}
