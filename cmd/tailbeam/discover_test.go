package main

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/linuskendall/tailbeam/internal/tailnet"
	"github.com/linuskendall/tailbeam/internal/transfer"
)

// An unrelated plaintext sender must not end unpinned discovery; a pinned
// sender in the other mode must.
func TestDiscoverModeMismatchFatalOnlyWhenPinned(t *testing.T) {
	peers := []*tailnet.Node{{ID: "nOTHER", TailscaleIPs: []string{"100.64.0.9"}}}
	mismatch := func(context.Context, *http.Client, string, *tailnet.Node) (candidate, error) {
		return candidate{}, transfer.ErrSenderPlaintext
	}
	for _, pinned := range []bool{false, true} {
		_, lastErr, fatal := discover(context.Background(), nil, peers, transfer.DefaultPort, mismatch, pinned)
		if !errors.Is(lastErr, transfer.ErrModeMismatch) {
			t.Fatalf("pinned=%v: lastErr %v", pinned, lastErr)
		}
		if (fatal != nil) != pinned {
			t.Fatalf("pinned=%v: fatal %v", pinned, fatal)
		}
	}
	gone := func(context.Context, *http.Client, string, *tailnet.Node) (candidate, error) {
		return candidate{}, transfer.ErrOfferGone
	}
	if _, _, fatal := discover(context.Background(), nil, peers, transfer.DefaultPort, gone, false); fatal == nil {
		t.Fatal("a finished offer must stay fatal")
	}
}
