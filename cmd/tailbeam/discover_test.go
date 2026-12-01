package main

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/linuskendall/tailbeam/internal/tailnet"
	"github.com/linuskendall/tailbeam/internal/transfer"
)

// An unrelated sender in the other mode, or with a finished offer, must not
// end unpinned discovery; the same answer from a pinned sender must.
func TestDiscoverFatalOnlyWhenPinned(t *testing.T) {
	peers := []*tailnet.Node{{ID: "nOTHER", TailscaleIPs: []string{"100.64.0.9"}}}
	for _, want := range []error{transfer.ErrSenderPlaintext, transfer.ErrOfferGone} {
		fail := func(context.Context, *http.Client, string, *tailnet.Node) (candidate, error) {
			return candidate{}, want
		}
		for _, pinned := range []bool{false, true} {
			_, lastErr, fatal := discover(context.Background(), nil, peers, transfer.DefaultPort, fail, pinned)
			if !errors.Is(lastErr, want) {
				t.Fatalf("%v, pinned=%v: lastErr %v", want, pinned, lastErr)
			}
			if (fatal != nil) != pinned {
				t.Fatalf("%v, pinned=%v: fatal %v", want, pinned, fatal)
			}
		}
	}
}
