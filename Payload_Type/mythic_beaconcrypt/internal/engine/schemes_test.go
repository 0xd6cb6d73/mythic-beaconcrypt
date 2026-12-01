package engine

import (
	"bytes"
	"context"
	"reflect"
	"testing"

	"github.com/0xd6cb6d73/mythic-beaconcrypt/internal/testsupport/mythicstore"
	"github.com/0xd6cb6d73/mythic-beaconcrypt/internal/wire"
)

func TestCapabilitiesAdvertiseBackendAliasesWithoutSharingSlices(t *testing.T) {
	store := mythicstore.New()
	e := testEngine(t, Config{}, store, &fakeFactory{})
	want := []string{"beaconcrypt", "Native", "WASM"}
	capabilities := e.Capabilities()
	if err := capabilities.Validate(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(capabilities.Schemes, want) {
		t.Fatalf("schemes=%v", capabilities.Schemes)
	}
	capabilities.Schemes[0] = "changed"
	if !reflect.DeepEqual(e.Capabilities().Schemes, want) {
		t.Fatal("caller changed advertised schemes")
	}
	for _, scheme := range []string{"native", "wasm", "other"} {
		request := testRequest(wire.PrepareProfile, testOperation)
		request.Scheme = scheme
		requireFailure(t, e.Handle(context.Background(), request), "invalid_input", wire.OutcomeRejected)
	}
	if len(store.Rows("beaconcrypt")) != 0 {
		t.Fatal("unsupported scheme provisioned an operation")
	}
}

// The aliases select a client implementation. They share one server identity,
// and each request's digest covers its own scheme.
func TestBackendAliasesShareIdentityAndKeepExactRequestDigests(t *testing.T) {
	store, factory := mythicstore.New(), &fakeFactory{}
	e := testEngine(t, Config{}, store, factory)
	var identity []byte
	for _, scheme := range []string{Scheme, SchemeNative, SchemeWASM} {
		t.Run(scheme, func(t *testing.T) {
			request := testRequest(wire.PrepareProfile, testOperation)
			request.Scheme = scheme
			profile := mustHandle(t, e, request)
			if identity == nil {
				identity = bytes.Clone(profile.AgentConfig)
			}
			if !bytes.Equal(identity, profile.AgentConfig) || factory.created != 1 {
				t.Fatal("alias created a separate identity")
			}
			beacon := newFakeBeacon()
			begin := beginRequest(profile, beacon)
			begin.Scheme = scheme
			session := mustHandle(t, e, begin)
			seal := sessionRequest(wire.Seal, session, []byte("server plaintext"))
			seal.Scheme = scheme
			sealed := mustHandle(t, e, seal)
			for _, retained := range []struct {
				request  wire.Request
				response wire.Response
			}{{begin, session}, {seal, sealed}} {
				changed := retained.request
				changed.Scheme = SchemeNative
				if changed.Scheme == retained.request.Scheme {
					changed.Scheme = SchemeWASM
				}
				requireFailure(t, e.Handle(context.Background(), changed), "request_conflict", wire.OutcomeRejected)
				if replay := mustHandle(t, e, retained.request); !reflect.DeepEqual(replay, retained.response) {
					t.Fatal("exact alias retry changed its saved result")
				}
			}
		})
	}
}
