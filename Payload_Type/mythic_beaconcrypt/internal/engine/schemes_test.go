package engine

import (
	"context"
	"reflect"
	"slices"
	"testing"

	"github.com/0xd6cb6d73/mythic-beaconcrypt/internal/testsupport/mythicstore"
	"github.com/0xd6cb6d73/mythic-beaconcrypt/internal/wirecheck"
	wire "github.com/MythicMeta/MythicContainer/cryptoproviderstructs"
)

func TestCapabilitiesAdvertiseOneSchemeWithoutSharingSlices(t *testing.T) {
	store := mythicstore.New()
	e := testEngine(t, Config{}, store, &fakeFactory{})
	want := []string{"beaconcrypt"}
	capabilities := e.Capabilities()
	if err := wirecheck.Capabilities(capabilities); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(capabilities.Schemes, want) {
		t.Fatalf("schemes=%v", capabilities.Schemes)
	}
	for _, scheme := range want {
		if !slices.Contains(capabilities.Schemes, scheme) {
			t.Fatalf("missing %s", scheme)
		}
	}
	capabilities.Schemes[0] = "changed"
	if !reflect.DeepEqual(e.Capabilities().Schemes, want) {
		t.Fatal("caller changed advertised schemes")
	}
	// Only the protocol scheme is accepted; client backends are build choices.
	for _, scheme := range []string{"Native", "WASM", "native", "wasm", "Beaconcrypt", "other"} {
		request := testRequest(wire.PrepareProfile, testOperation)
		request.Scheme = scheme
		requireFailure(t, e.Handle(context.Background(), request), "invalid_input", wire.OutcomeRejected)
	}
	if len(store.Rows("beaconcrypt")) != 0 {
		t.Fatal("unsupported scheme provisioned an operation")
	}
}

// A request's digest covers its scheme, so a retry that omits the scheme is a
// different request and cannot return the saved result.
func TestRetryWithDifferentSchemeIsRequestConflict(t *testing.T) {
	store, factory := mythicstore.New(), &fakeFactory{}
	e := testEngine(t, Config{}, store, factory)
	request := testRequest(wire.PrepareProfile, testOperation)
	request.Scheme = Scheme
	profile := mustHandle(t, e, request)
	begin := beginRequest(profile, newFakeBeacon())
	begin.Scheme = Scheme
	session := mustHandle(t, e, begin)
	seal := sessionRequest(wire.Seal, session, []byte("server plaintext"))
	seal.Scheme = Scheme
	sealed := mustHandle(t, e, seal)
	for _, retained := range []struct {
		request  wire.Request
		response wire.Response
	}{{begin, session}, {seal, sealed}} {
		changed := retained.request
		changed.Scheme = ""
		requireFailure(t, e.Handle(context.Background(), changed), "request_conflict", wire.OutcomeRejected)
		if replay := mustHandle(t, e, retained.request); !reflect.DeepEqual(replay, retained.response) {
			t.Fatal("exact retry changed its saved result")
		}
	}
}
