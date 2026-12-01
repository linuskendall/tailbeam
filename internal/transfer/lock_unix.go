//go:build !windows

package transfer

import (
	"errors"
	"os"
	"syscall"
)

// lockPartial takes an exclusive, non-blocking lock on a partial file, so two
// receives into the same directory cannot swap each other's partial file.
// Filesystems without flock support are tolerated.
func lockPartial(f *os.File) error {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return errPartialBusy
	}
	if errors.Is(err, syscall.ENOLCK) || errors.Is(err, syscall.EOPNOTSUPP) {
		return nil
	}
	return err
}
