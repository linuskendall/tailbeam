package transfer

import (
	"errors"
	"os"
	"syscall"
)

const (
	winDelete            = 0x00010000 // DELETE access right
	winFlagDeleteOnClose = 0x04000000 // FILE_FLAG_DELETE_ON_CLOSE
	winSharingViolation  = syscall.Errno(32)
)

// lockDest opens the lock file at path with no sharing, so a second open fails
// until the holder exits. Windows deletes the file when the handle closes.
func lockDest(path string) (*os.File, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ|syscall.GENERIC_WRITE|winDelete, 0, nil,
		syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL|winFlagDeleteOnClose, 0)
	if errors.Is(err, winSharingViolation) {
		return nil, errPartialBusy
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

func unlockDest(f *os.File) { f.Close() }
