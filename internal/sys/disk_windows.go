//go:build windows

package sys

func readRootDiskMB() (totalMB, usedMB int64) {
	return 0, 0
}
