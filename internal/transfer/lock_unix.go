//go:build !windows

package transfer

import (
	"errors"
	"os"
	"syscall"
)

// lockDest takes an exclusive, non-blocking flock on the lock file at path.
// Filesystems without flock support are tolerated.
func lockDest(path string) (*os.File, error) {
	for range 3 {
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0600)
		if err != nil {
			return nil, err
		}
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		switch {
		case errors.Is(err, syscall.EWOULDBLOCK):
			f.Close()
			return nil, errPartialBusy
		case errors.Is(err, syscall.ENOLCK) || errors.Is(err, syscall.EOPNOTSUPP):
			return f, nil
		case err != nil:
			f.Close()
			return nil, err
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
