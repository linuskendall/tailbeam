//go:build !windows

package transfer

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// flock is a variable so tests can simulate a filesystem without locks.
var flock = syscall.Flock

// lockDest takes an exclusive, non-blocking flock on the lock file at path.
// It fails if the filesystem cannot lock, since the lock guards the partial file.
func lockDest(path string) (*os.File, error) {
	for range 3 {
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0600)
		if err != nil {
			return nil, err
		}
		err = flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		switch {
		case errors.Is(err, syscall.EWOULDBLOCK):
			f.Close()
			return nil, errPartialBusy
		case err != nil:
			f.Close()
			return nil, fmt.Errorf("lock %s: %w (the output directory must support flock)", path, err)
		}
		// unlockDest removes the file before it unlocks; retry on a removed file.
		fst, err1 := f.Stat()
		pst, err2 := os.Lstat(path)
		if err1 == nil && err2 == nil && os.SameFile(fst, pst) {
			return f, nil
		}
		f.Close()
	}
	return nil, errPartialBusy
}

// unlockDest removes the lock file while it is still locked, then unlocks it.
func unlockDest(f *os.File) {
	os.Remove(f.Name())
	f.Close()
}
