package transfer

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// intercepted serves h, letting intercept answer a request first; intercept
// returns true when it has written the response.
func intercepted(t *testing.T, h http.Handler, intercept func(w http.ResponseWriter, r *http.Request) bool) *httptest.Server {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if intercept != nil && intercept(w, r) {
			return
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	return ts
}

func plainDownload(ctx context.Context, ts *httptest.Server, dir string, max int64, idle time.Duration) (string, error) {
	r, err := FetchPlainOffer(ctx, ts.Client(), ts.URL)
	if err != nil {
		return "", err
	}
	return r.Download(ctx, ts.Client(), ts.URL, testSender, dir, max, idle)
}

// rangeHeaders writes the 206 headers for the request's range of s's file and
// returns that range.
func rangeHeaders(w http.ResponseWriter, r *http.Request, s *SenderV2) (start, end int64) {
	start, end, _, _ = v2ParseRange(r.Header.Get("Range"), s.Offer.Size)
	w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end-1, s.Offer.Size))
	w.Header().Set("Content-Length", fmt.Sprint(end-start))
	w.WriteHeader(http.StatusPartialContent)
	return start, end
}

func isFile(r *http.Request) bool { return strings.HasPrefix(r.URL.Path, "/v2/file/") }
func isAck(r *http.Request) bool  { return strings.HasPrefix(r.URL.Path, "/v2/ack/") }

func TestV2FailedDownloadsNotPublishedOrAcked(t *testing.T) {
	data := randomData(2*testChunk+5, 7)
	for _, kind := range []string{"truncated", "corrupt", "limit"} {
		t.Run(kind, func(t *testing.T) {
			s := senderV2(t, writeSource(t, data), allow)
			var h http.Handler = s
			if kind == "corrupt" {
				h = &tap{h: s, flip: func(int) int64 { return 0 }}
			}
			var acked atomic.Bool
			ts := intercepted(t, h, func(w http.ResponseWriter, r *http.Request) bool {
				switch {
				case isAck(r):
					acked.Store(true)
					w.WriteHeader(http.StatusNoContent)
					return true
				case kind == "truncated" && isFile(r):
					start, end := rangeHeaders(w, r, s)
					w.Write(data[start : start+(end-start)/2])
					return true
				}
				return false
			})
			max := int64(1 << 30)
			if kind == "limit" {
				max = 1
			}
			dir := t.TempDir()
			if _, err := plainDownload(context.Background(), ts, dir, max, 0); err == nil {
				t.Fatal("accepted failed download")
			}
			if _, err := os.Lstat(filepath.Join(dir, "example.bin")); err == nil || acked.Load() {
				t.Fatal("published or acknowledged a failed download")
			}
		})
	}
}

func TestV2NoOverwriteOrSymlinkFollow(t *testing.T) {
	for _, symlink := range []bool{false, true} {
		t.Run(fmt.Sprint(symlink), func(t *testing.T) {
			s := senderV2(t, writeSource(t, []byte("new")), allow)
			ts := httptest.NewServer(s)
			defer ts.Close()
			dir := t.TempDir()
			dest := filepath.Join(dir, s.Offer.Name)
			target := dest
			if symlink {
				target = filepath.Join(t.TempDir(), "valuable")
				if err := os.Symlink(target, dest); err != nil {
					t.Skip(err)
				}
			}
			if err := os.WriteFile(target, []byte("keep me"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := plainDownload(context.Background(), ts, dir, 1024, 0); err == nil {
				t.Fatal("overwrote destination")
			}
			if got, _ := os.ReadFile(target); string(got) != "keep me" {
				t.Fatal("existing data was modified")
			}
		})
	}
}

func TestV2AckFailurePreservesVerifiedFile(t *testing.T) {
	data := []byte("verified")
	s := senderV2(t, writeSource(t, data), allow)
	ts := intercepted(t, s, func(w http.ResponseWriter, r *http.Request) bool {
		if isAck(r) {
			http.Error(w, "failure", 500)
			return true
		}
		return false
	})
	dest, err := plainDownload(context.Background(), ts, t.TempDir(), 1024, 0)
	if dest == "" || err == nil || !strings.Contains(err.Error(), "acknowledgement failed") {
		t.Fatalf("%q: %v", dest, err)
	}
	if got, _ := os.ReadFile(dest); !bytes.Equal(got, data) {
		t.Fatal("lost verified download")
	}
}

func TestV2DestinationCreatedDuringTransfer(t *testing.T) {
	s := senderV2(t, writeSource(t, []byte("new")), allow)
	dir := t.TempDir()
	dest := filepath.Join(dir, s.Offer.Name)
	var once sync.Once
	ts := intercepted(t, s, func(w http.ResponseWriter, r *http.Request) bool {
		if isFile(r) {
			once.Do(func() {
				if err := os.WriteFile(dest, []byte("winner"), 0600); err != nil {
					t.Error(err)
				}
			})
		}
		return false
	})
	if _, err := plainDownload(context.Background(), ts, dir, 1024, 0); err == nil {
		t.Fatal("overwrote concurrent file")
	}
	if got, _ := os.ReadFile(dest); string(got) != "winner" {
		t.Fatal("concurrent file modified")
	}
}

func TestV2SourceMutationDetected(t *testing.T) {
	path := writeSource(t, []byte("before"))
	s := senderV2(t, path, allow)
	if err := os.WriteFile(path, []byte("after!"), 0600); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s)
	defer ts.Close()
	dir := t.TempDir()
	if _, err := plainDownload(context.Background(), ts, dir, 1024, 0); err == nil {
		t.Fatal("accepted mutated source")
	}
	if _, err := os.Lstat(filepath.Join(dir, "example.bin")); err == nil {
		t.Fatal("published a mutated source")
	}
}

func TestV2OfferLimits(t *testing.T) {
	for _, body := range []string{strings.Repeat("x", maxMetadata+1), `{"version":1}`, `{"version":2,"size":-1}`} {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }))
		_, err := FetchPlainOffer(context.Background(), ts.Client(), ts.URL)
		ts.Close()
		if err == nil {
			t.Fatalf("accepted invalid offer %.40q", body)
		}
	}
}

func TestV2ServeLifecycle(t *testing.T) {
	for _, acknowledge := range []bool{true, false} {
		t.Run(fmt.Sprint(acknowledge), func(t *testing.T) {
			s := senderV2(t, writeSource(t, []byte("hello")), allow)
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- ServeV2(ctx, l, s) }()
			if acknowledge {
				c := &http.Client{Timeout: 3 * time.Second}
				defer c.CloseIdleConnections()
				base := "http://" + l.Addr().String()
				r, err := FetchPlainOffer(ctx, c, base)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := r.Download(ctx, c, base, testSender, t.TempDir(), 1024, 0); err != nil {
					t.Fatal(err)
				}
			} else {
				cancel()
			}
			select {
			case err := <-done:
				if acknowledge && err != nil {
					t.Fatal(err)
				}
				if !acknowledge && !errors.Is(err, context.Canceled) {
					t.Fatalf("cancellation returned %v", err)
				}
			case <-time.After(6 * time.Second):
				t.Fatal("sender failed to stop")
			}
		})
	}
}

func TestV2CompletedOfferGoneEverywhere(t *testing.T) {
	s := senderV2(t, writeSource(t, []byte("data")), allow)
	ts := httptest.NewServer(s)
	defer ts.Close()
	do := func(method, path string) int {
		r, _ := http.NewRequest(method, ts.URL+path, nil)
		r.Header.Set(browserGuardHeader, browserGuardValue)
		resp, err := ts.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if do("POST", "/v2/ack/"+s.Offer.ID) != http.StatusNoContent {
		t.Fatal("ack failed")
	}
	for _, c := range [][2]string{{"GET", "/v2/offer"}, {"GET", "/v2/manifest/" + s.Offer.ID}, {"GET", "/v2/file/" + s.Offer.ID}, {"POST", "/v2/ack/" + s.Offer.ID}} {
		if code := do(c[0], c[1]); code != http.StatusGone {
			t.Errorf("%v: %d", c, code)
		}
	}
}

// A black-holed client must neither block retries nor hold its handler forever.
func TestV2StalledClientDoesNotBlockRetry(t *testing.T) {
	data := bytes.Repeat([]byte{7}, 64<<20)
	s := senderV2(t, writeSource(t, data), allow)
	s.writeIdle = 300 * time.Millisecond
	ts := httptest.NewServer(s)
	defer ts.Close()

	conn, err := net.Dial("tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	req := "GET /v2/file/" + s.Offer.ID + " HTTP/1.1\r\nHost: x\r\n" + browserGuardHeader + ": " + browserGuardValue + "\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // handler is now blocked writing

	// A concurrent download succeeds while the stalled one is stuck.
	if _, err := plainDownload(context.Background(), ts, t.TempDir(), 1<<30, 0); err != nil {
		t.Fatalf("download during stall: %v", err)
	}

	// The stalled stream is cut off by the write deadline: it ends short.
	time.Sleep(time.Second)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _ := io.Copy(io.Discard, conn)
	if n >= int64(len(data)) {
		t.Fatalf("stalled stream was not terminated (%d bytes)", n)
	}
}

func TestV2IdleTimeoutAbortsDownload(t *testing.T) {
	data := []byte("0123456789")
	s := senderV2(t, writeSource(t, data), allow)
	release := make(chan struct{})
	defer close(release)
	ts := intercepted(t, s, func(w http.ResponseWriter, r *http.Request) bool {
		if !isFile(r) {
			return false
		}
		rangeHeaders(w, r, s)
		w.Write(data[:5])
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
		return true
	})
	dir := t.TempDir()
	start := time.Now()
	if _, err := plainDownload(context.Background(), ts, dir, 1024, 200*time.Millisecond); err == nil {
		t.Fatal("stalled download succeeded")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("watchdog too slow")
	}
	if _, err := os.Lstat(filepath.Join(dir, "example.bin")); err == nil {
		t.Fatal("published a stalled download")
	}
}

func TestV2IdleTimeoutDoesNotCapSlowProgress(t *testing.T) {
	data := []byte("0123456789")
	s := senderV2(t, writeSource(t, data), allow)
	ts := intercepted(t, s, func(w http.ResponseWriter, r *http.Request) bool {
		if !isFile(r) {
			return false
		}
		start, end := rangeHeaders(w, r, s)
		for i := start; i < end; i++ {
			w.Write(data[i : i+1])
			w.(http.Flusher).Flush()
			time.Sleep(60 * time.Millisecond) // total 600ms > idle 250ms
		}
		return true
	})
	if _, err := plainDownload(context.Background(), ts, t.TempDir(), 1024, 250*time.Millisecond); err != nil {
		t.Fatal(err)
	}
}

func TestV2StartedClosesOnDataRequestOnly(t *testing.T) {
	s := senderV2(t, writeSource(t, []byte("x")), allow)
	ts := httptest.NewServer(s)
	defer ts.Close()
	if _, err := FetchPlainOffer(context.Background(), ts.Client(), ts.URL); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.Started():
		t.Fatal("offer fetch counted as transfer start")
	default:
	}
	if _, err := plainDownload(context.Background(), ts, t.TempDir(), 10, 0); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.Started():
	default:
		t.Fatal("not started")
	}
}

func TestV2InsufficientSpaceFailsFast(t *testing.T) {
	dir := t.TempDir()
	const size = 1 << 40
	if free, ok, err := freeSpace(dir); err != nil || !ok || free >= size {
		t.Skip("free-space check unsupported here, or the disk is larger than the test file")
	}
	o := OfferV2{2, strings.Repeat("ab", 32), "big", size, v2MaxChunk, v2Hash, ""}
	manifest := make([]byte, o.chunks()*v2ChunkHashSize)
	o.Root = hex.EncodeToString(v2Root(o.Size, o.ChunkSize, manifest))
	var called atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v2/offer":
			json.NewEncoder(w).Encode(o)
		case strings.HasPrefix(r.URL.Path, "/v2/manifest/"):
			w.Header().Set("Content-Length", fmt.Sprint(len(manifest)))
			w.Write(manifest)
		default:
			called.Store(true)
			http.Error(w, "unexpected", 500)
		}
	}))
	defer ts.Close()
	_, err := plainDownload(context.Background(), ts, dir, 1<<62, 0)
	if err == nil || !strings.Contains(err.Error(), "free space") {
		t.Fatalf("got %v", err)
	}
	if called.Load() {
		t.Fatal("requested file data despite insufficient space")
	}
	if _, err := os.Lstat(filepath.Join(dir, "big")); err == nil {
		t.Fatal("published a file")
	}
}

func testOffer(size int64, root string) OfferV2 {
	return OfferV2{Version: 2, ID: strings.Repeat("a", 64), Name: "example.bin", Size: size, ChunkSize: testChunk, Hash: v2Hash, Root: root}
}

// A second receive of the same name into the same directory must wait for
// nothing and touch nothing: it fails before it looks at the partial file.
func TestLockDestRefusesSecondReceive(t *testing.T) {
	path := v2LockPath(t.TempDir(), "example.bin")
	l, err := lockDest(path)
	if err != nil {
		t.Fatal(err)
	}
	if g, err := lockDest(path); !errors.Is(err, errPartialBusy) {
		if g != nil {
			unlockDest(g)
		}
		t.Fatalf("second lockDest: want errPartialBusy, got %v", err)
	}
	unlockDest(l)
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lock file left behind: %v", err)
	}
	l, err = lockDest(path)
	if err != nil {
		t.Fatalf("after release: %v", err)
	}
	unlockDest(l)
}

// Fresh receives that start together: exactly one downloads and publishes,
// and the others fail without removing its partial file.
func TestConcurrentFreshReceivesKeepOnePartial(t *testing.T) {
	data := randomData(3*testChunk, 11)
	s := senderV2(t, writeSource(t, data), allow)
	for iter := range 50 {
		release := make(chan struct{})
		ts := intercepted(t, s, func(w http.ResponseWriter, r *http.Request) bool {
			if isAck(r) { // keep the shared offer open for the next iteration
				w.WriteHeader(http.StatusNoContent)
				return true
			}
			if isFile(r) {
				<-release
			}
			return false
		})
		dir := t.TempDir()
		const n = 4
		start := make(chan struct{})
		results := make(chan error, n)
		for range n {
			go func() {
				<-start
				_, err := plainDownload(context.Background(), ts, dir, 1<<20, 0)
				results <- err
			}()
		}
		close(start)
		var errs []error
		timeout := time.After(5 * time.Second)
	wait:
		for len(errs) < n-1 {
			select {
			case err := <-results:
				errs = append(errs, err)
			case <-timeout:
				break wait
			}
		}
		close(release)
		for len(errs) < n {
			errs = append(errs, <-results)
		}
		ok := 0
		for _, err := range errs {
			switch {
			case err == nil:
				ok++
			case !errors.Is(err, errPartialBusy):
				t.Fatalf("iteration %d: %v", iter, err)
			}
		}
		if ok != 1 {
			t.Fatalf("iteration %d: %d receives succeeded", iter, ok)
		}
		if got, _ := os.ReadFile(filepath.Join(dir, "example.bin")); !bytes.Equal(got, data) {
			t.Fatalf("iteration %d: published file differs", iter)
		}
		onlyEntry(t, dir, "example.bin")
	}
}

// Blocks reserved by preallocate count as already allocated, so a resume does
// not ask for the same space twice.
func TestAllocatedBytesSeesPreallocation(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	f, err := os.Create(filepath.Join(t.TempDir(), "p"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	const size = 8 << 20
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
	if err := preallocate(f, size); err != nil {
		t.Fatal(err)
	}
	alloc, ok := allocatedBytes(f)
	if !ok {
		t.Fatal("allocatedBytes unavailable on linux")
	}
	if alloc == 0 {
		t.Skip("filesystem ignores fallocate")
	}
	if alloc < size {
		t.Fatalf("allocated %d, want at least %d", alloc, size)
	}
}

type ackSource struct {
	chunkSource
	errs  []error
	sent  []bool // whether each attempt reports its request as written
	calls int
}

func (a *ackSource) ack(ctx context.Context) error {
	a.calls++
	if len(a.sent) > 0 {
		if a.sent[0] {
			httptrace.ContextClientTrace(ctx).WroteRequest(httptrace.WroteRequestInfo{})
		}
		a.sent = a.sent[1:]
	}
	if len(a.errs) == 0 {
		return nil
	}
	err := a.errs[0]
	a.errs = a.errs[1:]
	return err
}

// ackResult names the outcome of ackWithRetry as in its doc comment.
func ackResult(unconfirmed bool, err error) string {
	switch {
	case err == nil && unconfirmed:
		return "unconfirmed"
	case err == nil:
		return "confirmed"
	case httpStatus(err) || errors.Is(err, ErrOfferGone) || strings.Contains(err.Error(), "sender rejected it"):
		return "rejected"
	default:
		return "failed"
	}
}

func TestAckWithRetry(t *testing.T) {
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	// Each step is one attempt: "lost" was written with no reply, "unsent"
	// failed before the write, "refused" is a refused connection.
	steps := map[string]struct {
		err  error
		sent bool
	}{
		"2xx": {nil, true}, "403": {statusError(403), true}, "410": {ErrOfferGone, true},
		"lost": {io.ErrUnexpectedEOF, true}, "unsent": {io.EOF, false}, "refused": {refused, false},
	}
	for _, tc := range []struct {
		attempts string
		want     string
	}{
		{"2xx", "confirmed"},
		{"unsent 2xx", "confirmed"},
		{"403 2xx", "confirmed"},
		{"lost 2xx", "confirmed"},
		{"403 403 403", "rejected"},
		{"403 refused refused", "rejected"},
		{"403 410", "rejected"},
		{"410", "rejected"},
		{"lost 403 refused", "rejected"},
		{"lost 403 403", "rejected"},
		{"lost 403 410", "rejected"},
		{"lost 410", "unconfirmed"},
		{"lost refused", "unconfirmed"},
		{"lost unsent refused", "unconfirmed"},
		{"403 lost refused", "unconfirmed"},
		{"403 lost 410", "unconfirmed"},
		{"refused refused refused", "failed"},
		{"unsent unsent unsent", "failed"},
		{"lost lost lost", "failed"},
	} {
		src := &ackSource{}
		for _, s := range strings.Fields(tc.attempts) {
			src.errs = append(src.errs, steps[s].err)
			src.sent = append(src.sent, steps[s].sent)
		}
		calls := len(src.errs)
		unconfirmed, err := ackWithRetry(context.Background(), src)
		if got := ackResult(unconfirmed, err); got != tc.want || src.calls != calls {
			t.Errorf("%s: got %s after %d calls (err %v), want %s after %d", tc.attempts, got, src.calls, err, tc.want, calls)
		}
	}
}

// The same rule over HTTP: "drop" reads the request and closes the
// connection without a reply.
func TestAckWithRetryHTTP(t *testing.T) {
	for _, tc := range []struct {
		replies []string
		want    string
	}{
		{[]string{"204"}, "confirmed"},
		{[]string{"drop", "204"}, "confirmed"},
		{[]string{"403", "410"}, "rejected"},
		{[]string{"403", "403", "403"}, "rejected"},
		{[]string{"drop", "403", "403"}, "rejected"},
		{[]string{"drop", "410"}, "unconfirmed"},
	} {
		var n atomic.Int32
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reply := tc.replies[min(int(n.Add(1))-1, len(tc.replies)-1)]
			if reply == "drop" {
				conn, _, err := http.NewResponseController(w).Hijack()
				if err == nil {
					conn.Close()
				}
				return
			}
			code, _ := strconv.Atoi(reply)
			w.WriteHeader(code)
		}))
		src := &plainSource{c: ts.Client(), base: ts.URL, o: OfferV2{ID: "x"}}
		unconfirmed, err := ackWithRetry(context.Background(), src)
		ts.Close()
		if got := ackResult(unconfirmed, err); got != tc.want || int(n.Load()) != len(tc.replies) {
			t.Errorf("%v: got %s after %d requests (err %v), want %s", tc.replies, got, n.Load(), err, tc.want)
		}
	}
}

// lostAckReply delivers the first acknowledgement, waits for the sender to
// stop, then reports the reply as lost.
type lostAckReply struct {
	rt      http.RoundTripper
	stopped <-chan error
	done    atomic.Bool
}

func (l *lostAckReply) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := l.rt.RoundTrip(r)
	if err != nil || !strings.HasSuffix(r.URL.Path, "/ack") && !isAck(r) || l.done.Swap(true) {
		return resp, err
	}
	resp.Body.Close()
	if err := <-l.stopped; err != nil {
		return nil, err
	}
	return nil, io.ErrUnexpectedEOF
}

// With a real sender, a lost ack reply is followed by connection refused,
// because the sender exits after the ack. The receive still succeeds.
func TestLostAckReplyAfterSenderExits(t *testing.T) {
	for _, mode := range []string{"plaintext", "e2e"} {
		t.Run(mode, func(t *testing.T) {
			data := randomData(2*testChunk+3, 31)
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			stopped := make(chan error, 1)
			tr := &http.Transport{}
			defer tr.CloseIdleConnections()
			c := &http.Client{Transport: &lostAckReply{rt: tr, stopped: stopped}}
			base := "http://" + l.Addr().String()
			var warn bytes.Buffer
			var dest string
			if mode == "plaintext" {
				s := senderV2(t, writeSource(t, data), allow)
				go func() { stopped <- ServeV2(ctx, l, s) }()
				r, err := FetchPlainOffer(ctx, c, base)
				if err != nil {
					t.Fatal(err)
				}
				r.Progress = &warn
				dest, err = r.Download(ctx, c, base, testSender, t.TempDir(), 1<<20, 0)
				if err != nil {
					t.Fatal(err)
				}
			} else {
				code := newCode(t)
				s := senderE2E(t, writeSource(t, data), code, allow)
				go func() { stopped <- ServeE2E(ctx, l, s) }()
				o, err := FetchE2EOffer(ctx, c, base, code, testSender, testReceiver)
				if err != nil {
					t.Fatal(err)
				}
				o.Progress = &warn
				dest, err = o.Download(ctx, c, base, testSender, t.TempDir(), 1<<20, 0)
				if err != nil {
					t.Fatal(err)
				}
			}
			if got, _ := os.ReadFile(dest); !bytes.Equal(got, data) {
				t.Fatal("saved file differs")
			}
			if !strings.Contains(warn.String(), "warning: the acknowledgement reply was lost") {
				t.Fatalf("no warning: %q", warn.String())
			}
		})
	}
}

// rejectAck makes the sender answer the first acknowledgement with 403, then
// stops the sender before the reply reaches the receiver.
type rejectAck struct {
	rt     http.RoundTripper
	reject *atomic.Bool
	stop   func()
	done   atomic.Bool
}

func (a *rejectAck) RoundTrip(r *http.Request) (*http.Response, error) {
	ack := strings.HasSuffix(r.URL.Path, "/ack") || isAck(r)
	if !ack || a.done.Swap(true) {
		return a.rt.RoundTrip(r)
	}
	a.reject.Store(true)
	resp, err := a.rt.RoundTrip(r)
	a.stop()
	return resp, err
}

// A sender that rejects the acknowledgement and then exits never recorded it,
// so the receive must fail even though the file is saved.
func TestRejectedAckThenSenderExits(t *testing.T) {
	for _, mode := range []string{"plaintext", "e2e"} {
		t.Run(mode, func(t *testing.T) {
			data := randomData(2*testChunk+3, 37)
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			sctx, scancel := context.WithCancel(ctx)
			defer scancel()
			var reject atomic.Bool
			auth := func(context.Context, string) error {
				if reject.Load() {
					return errors.New("identity changed")
				}
				return nil
			}
			stopped := make(chan error, 1)
			tr := &http.Transport{}
			defer tr.CloseIdleConnections()
			c := &http.Client{Transport: &rejectAck{rt: tr, reject: &reject, stop: func() { scancel(); <-stopped }}}
			base := "http://" + l.Addr().String()
			var warn bytes.Buffer
			dir := t.TempDir()
			if mode == "plaintext" {
				s := senderV2(t, writeSource(t, data), auth)
				go func() { stopped <- ServeV2(sctx, l, s) }()
				r, err := FetchPlainOffer(ctx, c, base)
				if err != nil {
					t.Fatal(err)
				}
				r.Progress = &warn
				_, err = r.Download(ctx, c, base, testSender, dir, 1<<20, 0)
				if err == nil || !strings.Contains(err.Error(), "rejected it with HTTP 403") {
					t.Fatalf("err = %v, warnings %q", err, warn.String())
				}
			} else {
				code := newCode(t)
				s := senderE2E(t, writeSource(t, data), code, auth)
				go func() { stopped <- ServeE2E(sctx, l, s) }()
				o, err := FetchE2EOffer(ctx, c, base, code, testSender, testReceiver)
				if err != nil {
					t.Fatal(err)
				}
				o.Progress = &warn
				_, err = o.Download(ctx, c, base, testSender, dir, 1<<20, 0)
				if err == nil || !strings.Contains(err.Error(), "rejected it with HTTP 403") {
					t.Fatalf("err = %v, warnings %q", err, warn.String())
				}
			}
			// The file itself was verified chunk by chunk and stays published.
			if got, _ := os.ReadFile(filepath.Join(dir, "example.bin")); !bytes.Equal(got, data) {
				t.Fatal("saved file differs")
			}
		})
	}
}
