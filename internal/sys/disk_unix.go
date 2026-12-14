//go:build !windows

package sys

import "syscall"

func readRootDiskMB() (totalMB, usedMB int64) {
	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err != nil || st.Bsize <= 0 {
		return 0, 0
	}
	bsize := uint64(st.Bsize)
	totalBytes := st.Blocks * bsize
	var usedBytes uint64
	if st.Blocks > st.Bfree {
		usedBytes = (st.Blocks - st.Bfree) * bsize
	}
	return int64(totalBytes / (1024 * 1024)), int64(usedBytes / (1024 * 1024))
}
