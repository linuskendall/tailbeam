//go:build !windows

package transfer

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A filesystem that cannot lock (NFS without lockd, for example) must stop
// the receive before it touches the partial file, not run it unguarded.
func TestReceiveFailsWithoutFlock(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.ENOLCK, syscall.EOPNOTSUPP, syscall.ENOSYS} {
		t.Run(errno.Error(), func(t *testing.T) {
			flock = func(int, int) error { return errno }
			defer func() { flock = syscall.Flock }()
			s := senderV2(t, writeSource(t, randomData(2*testChunk, 41)), allow)
			ts := intercepted(t, s, nil)
			dir := t.TempDir()
			_, err := plainDownload(context.Background(), ts, dir, 1<<20, 0)
			if !errors.Is(err, errno) || !strings.Contains(err.Error(), "must support flock") {
				t.Fatalf("err = %v", err)
			}
			part, state := V2PartialPaths(dir, testSender, "example.bin")
			for _, p := range []string{part, state, filepath.Join(dir, "example.bin")} {
				if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("%s exists after a failed lock", p)
				}
			}
		})
	}
}
