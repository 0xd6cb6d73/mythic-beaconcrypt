package engine

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0xd6cb6d73/mythic-beaconcrypt/internal/testsupport/mythicstore"
	"github.com/0xd6cb6d73/mythic-beaconcrypt/internal/wirecheck"
	wire "github.com/MythicMeta/MythicContainer/cryptoproviderstructs"
	"github.com/google/uuid"
)

const testOperation = 7

func testEngine(t *testing.T, config Config, store *mythicstore.Store, factory *fakeFactory) *Engine {
	t.Helper()
	e, err := New(config, factory, store)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	return e
}

func testRequest(method string, operation int) wire.Request {
	return wire.Request{APIVersion: wire.APIVersion, RequestID: uuid.NewString(), OperationScopeID: operation, Method: method, Scheme: Scheme, AuthContext: "auth-context"}
}

func mustHandle(t *testing.T, e *Engine, request wire.Request) wire.Response {
	t.Helper()
	response := e.Handle(context.Background(), request)
	if err := wirecheck.Response(response, request); err != nil || !response.Success {
		t.Fatalf("%s failed: %+v (%v)", request.Method, response.Error, err)
	}
	return response
}

func requireFailure(t *testing.T, response wire.Response, code, outcome string) {
	t.Helper()
	if response.Success || response.Error == nil || response.Error.Code != code || response.Error.Outcome != outcome || len(response.Message) != 0 {
		t.Fatalf("response=%+v error=%+v, want %s/%s", response, response.Error, code, outcome)
	}
}

func prepare(t *testing.T, e *Engine, operation int) wire.Response {
	t.Helper()
	return mustHandle(t, e, testRequest(wire.PrepareProfile, operation))
}

func beginRequest(profile wire.Response, beacon *fakeBeacon) wire.Request {
	request := testRequest(wire.BeginSession, profile.OperationScopeID)
	request.ProfileRef, request.Namespace, request.StateID = profile.ProfileRef, profile.Namespace, profile.StateID
	request.PayloadUUID, request.NextUUID = uuid.NewString(), uuid.NewString()
	request.Message, _ = json.Marshal(map[string]string{"action": "staging", "session_id": "session-" + request.RequestID, "data": base64.StdEncoding.EncodeToString(beacon.registration)})
	return request
}

// begin registers a new fake beacon and returns it with its session binding.
func begin(t *testing.T, e *Engine, profile wire.Response) (*fakeBeacon, wire.Response) {
	t.Helper()
	beacon := newFakeBeacon()
	request := beginRequest(profile, beacon)
	session := mustHandle(t, e, request)
	var outer struct {
		UUID string `json:"uuid"`
		Data []byte `json:"data"`
	}
	if err := json.Unmarshal(session.Message, &outer); err != nil || outer.UUID != request.NextUUID {
		t.Fatalf("staging reply: %v", err)
	}
	initial, ok := parseFakeFrame(outer.Data, "FI")
	if !ok || !strings.Contains(string(initial.payload), request.NextUUID) {
		t.Fatal("registration reply does not carry the next route")
	}
	beacon.keyID = initial.keyID
	if session.SessionRef != sessionRef(initial.keyID) || !validRowStateID(session.StateID) || session.StateID == profile.StateID {
		t.Fatalf("session binding: %+v", session)
	}
	return beacon, session
}

func sessionRequest(method string, session wire.Response, message []byte) wire.Request {
	request := testRequest(method, session.OperationScopeID)
	request.ProfileRef, request.SessionRef, request.Namespace, request.StateID, request.Message = session.ProfileRef, session.SessionRef, session.Namespace, session.StateID, message
	return request
}

func openPayload(t *testing.T, sealed []byte) string {
	t.Helper()
	frame, ok := parseFakeFrame(sealed, "FS")
	if !ok {
		t.Fatal("sealed message is not a valid frame")
	}
	return string(frame.payload)
}

func TestLifecycleAndExactResultReplay(t *testing.T) {
	store, factory := mythicstore.New(), &fakeFactory{}
	e := testEngine(t, Config{ServerKID: 41}, store, factory)
	profile := prepare(t, e, testOperation)
	var material struct {
		Version   int    `json:"version"`
		ServerKID string `json:"server_kid"`
		PK        []byte `json:"server_public_key"`
		MLDSA     []byte `json:"server_mldsa_public_key"`
	}
	if err := json.Unmarshal(profile.AgentConfig, &material); err != nil || material.Version != 2 || material.ServerKID != "41" || len(material.PK) == 0 || len(material.MLDSA) == 0 {
		t.Fatalf("profile material: %s %v", profile.AgentConfig, err)
	}
	if again := prepare(t, e, testOperation); !bytes.Equal(again.AgentConfig, profile.AgentConfig) || again.ProfileRef != profile.ProfileRef || factory.created != 1 {
		t.Fatal("a second profile created a second identity")
	}
	beacon, session := begin(t, e, profile)
	if beacon.keyID != 42 {
		t.Fatalf("first session key ID is %d, want the server key ID plus one", beacon.keyID)
	}

	open := sessionRequest(wire.Open, session, beacon.frame([]byte{0, 255, 128, '\n'}))
	opened := mustHandle(t, e, open)
	if !bytes.Equal(opened.Message, []byte{0, 255, 128, '\n'}) {
		t.Fatal("open lost plaintext")
	}
	seal := sessionRequest(wire.Seal, session, []byte("tasking"))
	sealed := mustHandle(t, e, seal)
	if openPayload(t, sealed.Message) != "tasking" {
		t.Fatal("seal lost plaintext")
	}
	for _, retained := range []struct {
		request  wire.Request
		response wire.Response
	}{{open, opened}, {seal, sealed}} {
		retry := retained.request
		retry.AuthContext = "renewed"
		replay := mustHandle(t, e, retry)
		retained.response.AuthContext = "renewed"
		if !reflect.DeepEqual(replay, retained.response) {
			t.Fatalf("%s retry changed its result", retry.Method)
		}
		changed := retained.request
		changed.Message = append(bytes.Clone(changed.Message), 'x')
		requireFailure(t, e.Handle(context.Background(), changed), "request_conflict", wire.OutcomeRejected)
	}
}

func TestRegistrationRetryReturnsSavedResult(t *testing.T) {
	store := mythicstore.New()
	e := testEngine(t, Config{}, store, &fakeFactory{})
	profile := prepare(t, e, testOperation)
	beacon := newFakeBeacon()
	request := beginRequest(profile, beacon)
	first := mustHandle(t, e, request)
	rows := len(store.Rows("beaconcrypt"))
	request.AuthContext = "renewed"
	replay := mustHandle(t, e, request)
	first.AuthContext = "renewed"
	if !reflect.DeepEqual(first, replay) || len(store.Rows("beaconcrypt")) != rows {
		t.Fatal("registration retry did not return its saved result")
	}
}

// Each open and seal costs one get_result, one load and one commit, and reads
// and writes only its own session row, however many sessions exist.
func TestStorageCostPerMessageIsConstant(t *testing.T) {
	store := mythicstore.New()
	e := testEngine(t, Config{}, store, &fakeFactory{})
	profile := prepare(t, e, testOperation)
	beacon, session := begin(t, e, profile)
	measure := func() mythicstore.Stats {
		store.ResetStats()
		mustHandle(t, e, sessionRequest(wire.Open, session, beacon.frame([]byte("in"))))
		mustHandle(t, e, sessionRequest(wire.Seal, session, []byte("out")))
		return store.Stats()
	}
	few := measure()
	for range 50 {
		begin(t, e, profile)
	}
	many := measure()
	if few.Lookups != 2 || few.Loads != 2 || few.Commits != 2 {
		t.Fatalf("storage calls for one open and one seal: %+v", few)
	}
	if many.Loads != few.Loads || many.Commits != few.Commits || many.Lookups != few.Lookups || many.StateBytesRead != few.StateBytesRead || many.StateBytesWritten != few.StateBytesWritten {
		t.Fatalf("per-message storage grew with sessions: 1 session %+v, 51 sessions %+v", few, many)
	}
}

func TestLostCommitAcknowledgementIsReconciledThroughGetResult(t *testing.T) {
	store := mythicstore.New()
	e := testEngine(t, Config{}, store, &fakeFactory{})
	profile := prepare(t, e, testOperation)
	_, session := begin(t, e, profile)
	seal := sessionRequest(wire.Seal, session, []byte("first"))
	store.LoseNextCommitAcknowledgement()
	store.ResetStats()
	sealed := mustHandle(t, e, seal)
	if stats := store.Stats(); stats.Commits != 1 || stats.Lookups != 2 {
		t.Fatalf("lost acknowledgement was not reconciled by get_result: %+v", stats)
	}
	if replay := mustHandle(t, e, seal); !bytes.Equal(replay.Message, sealed.Message) {
		t.Fatal("retry after a lost acknowledgement changed the result")
	}
	next := mustHandle(t, e, sessionRequest(wire.Seal, session, []byte("second")))
	if frame, _ := parseFakeFrame(next.Message, "FS"); frame.seq != 3 {
		t.Fatalf("session after reconciliation: sequence %d, want 3", frame.seq)
	}

	// A registration whose completion acknowledgement is lost is reconciled
	// the same way, against the identity row.
	store.BeforeCommit = func(request wire.CommitRequest) {
		if request.Result != nil {
			store.BeforeCommit = nil
			store.LoseNextCommitAcknowledgement()
		}
	}
	beacon, registered := begin(t, e, profile)
	mustHandle(t, e, sessionRequest(wire.Open, registered, beacon.frame([]byte("after reconciliation"))))
}

func TestFailedCommitAppliesNothingAndIsRetriedOrLeftUnresolved(t *testing.T) {
	store := mythicstore.New()
	e := testEngine(t, Config{}, store, &fakeFactory{})
	profile := prepare(t, e, testOperation)
	_, session := begin(t, e, profile)

	// A commit that finds the row changed by another writer starts again.
	store.FailNextCommit(&wirecheck.PreconditionError{StateID: session.StateID})
	store.ResetStats()
	sealed := mustHandle(t, e, sessionRequest(wire.Seal, session, []byte("retried")))
	if frame, _ := parseFakeFrame(sealed.Message, "FS"); frame.seq != 2 || store.Stats().Commits != 2 {
		t.Fatalf("precondition retry: sequence %d, stats %+v", frame.seq, store.Stats())
	}

	// An uncertain failure that did not apply leaves the request unresolved;
	// Mythic's retry of the same request then runs it once.
	before := store.Rows("beaconcrypt")[session.StateID]
	store.FailNextCommit(errors.New("connection reset"))
	seal := sessionRequest(wire.Seal, session, []byte("uncertain"))
	requireFailure(t, e.Handle(context.Background(), seal), "storage_unavailable", wire.OutcomeUnresolved)
	if after := store.Rows("beaconcrypt")[session.StateID]; after.Revision != before.Revision {
		t.Fatal("failed commit changed the session row")
	}
	retried := mustHandle(t, e, seal)
	if frame, _ := parseFakeFrame(retried.Message, "FS"); frame.seq != 3 {
		t.Fatalf("retry after an unapplied commit used sequence %d, want 3", frame.seq)
	}

	// Writers that keep changing the row exhaust the attempts.
	store.BeforeCommit = func(wire.CommitRequest) { store.FailNextCommit(&wirecheck.PreconditionError{StateID: session.StateID}) }
	requireFailure(t, e.Handle(context.Background(), sessionRequest(wire.Seal, session, []byte("contended"))), "storage_conflict", wire.OutcomeUnresolved)
	store.BeforeCommit = nil
}

func TestReplaysAreRejectedAfterTheirResultsAreDeleted(t *testing.T) {
	store := mythicstore.New()
	e := testEngine(t, Config{}, store, &fakeFactory{})
	profile := prepare(t, e, testOperation)
	beacon := newFakeBeacon()
	register := beginRequest(profile, beacon)
	session := mustHandle(t, e, register)
	var outer struct {
		Data []byte `json:"data"`
	}
	_ = json.Unmarshal(session.Message, &outer)
	initial, _ := parseFakeFrame(outer.Data, "FI")
	beacon.keyID = initial.keyID
	open := sessionRequest(wire.Open, session, beacon.frame([]byte("once")))
	mustHandle(t, e, open)

	store.DeleteResults()
	store.ResetStats()
	for _, sameID := range []bool{true, false} {
		replay := open
		registration := register
		if !sameID {
			replay.RequestID, registration.RequestID = uuid.NewString(), uuid.NewString()
		}
		requireFailure(t, e.Handle(context.Background(), replay), "authentication_failed", wire.OutcomeRejected)
		requireFailure(t, e.Handle(context.Background(), registration), "registration_refused", wire.OutcomeRejected)
	}
	if stats := store.Stats(); stats.Commits != 0 {
		t.Fatalf("rejected replays committed: %+v", stats)
	}
	mustHandle(t, e, sessionRequest(wire.Open, session, beacon.frame([]byte("session continues"))))
}

func TestInterruptedRegistrationIsRejectedOnRetry(t *testing.T) {
	for _, interruption := range []string{"completion commit fails", "native completion fails"} {
		t.Run(interruption, func(t *testing.T) {
			store, factory := mythicstore.New(), &fakeFactory{}
			e := testEngine(t, Config{}, store, factory)
			profile := prepare(t, e, testOperation)
			request := beginRequest(profile, newFakeBeacon())
			if interruption == "native completion fails" {
				// Acceptance's own native step must succeed first.
				store.BeforeCommit = func(wire.CommitRequest) {
					store.BeforeCommit = nil
					factory.failNext(errors.New("native failure"))
				}
				requireFailure(t, e.Handle(context.Background(), request), "registration_failed", wire.OutcomeRejected)
			} else {
				store.BeforeCommit = func(commit wire.CommitRequest) {
					if commit.Result != nil {
						store.BeforeCommit = nil
						store.FailNextCommit(errors.New("connection reset"))
					}
				}
				requireFailure(t, e.Handle(context.Background(), request), "storage_unavailable", wire.OutcomeUnresolved)
			}
			rows := len(store.Rows("beaconcrypt"))
			requireFailure(t, e.Handle(context.Background(), request), "registration_refused", wire.OutcomeRejected)
			if got := len(store.Rows("beaconcrypt")); got != rows {
				t.Fatalf("refused retry wrote rows: %d -> %d", rows, got)
			}
		})
	}
}

func TestOperationsDoNotSeeEachOthersRows(t *testing.T) {
	store := mythicstore.New()
	e := testEngine(t, Config{}, store, &fakeFactory{})
	profileA, profileB := prepare(t, e, 1), prepare(t, e, 2)
	if profileA.StateID == profileB.StateID || bytes.Equal(profileA.AgentConfig, profileB.AgentConfig) {
		t.Fatal("operations share an identity")
	}
	beaconA, sessionA := begin(t, e, profileA)
	_, sessionB := begin(t, e, profileB)
	if sessionA.SessionRef != sessionB.SessionRef || sessionA.StateID == sessionB.StateID {
		t.Fatalf("expected equal key IDs in separate lineages: %s/%s %s/%s", sessionA.SessionRef, sessionA.StateID, sessionB.SessionRef, sessionB.StateID)
	}
	before := store.Rows("beaconcrypt")[sessionA.StateID]
	// Operation 2 naming operation 1's session row reads its own peer row
	// instead, and refuses.
	foreign := sessionRequest(wire.Seal, sessionA, []byte("cross-operation"))
	foreign.OperationScopeID, foreign.ProfileRef = 2, profileB.ProfileRef
	requireFailure(t, e.Handle(context.Background(), foreign), "unavailable_session", wire.OutcomeRejected)
	frame := beaconA.frame([]byte("cross-operation"))
	foreignOpen := sessionRequest(wire.Open, sessionA, frame)
	foreignOpen.OperationScopeID, foreignOpen.ProfileRef = 2, profileB.ProfileRef
	requireFailure(t, e.Handle(context.Background(), foreignOpen), "unavailable_session", wire.OutcomeRejected)
	if after := store.Rows("beaconcrypt")[sessionA.StateID]; after.Revision != before.Revision {
		t.Fatal("another operation changed this session")
	}
	// A saved result of operation 1 is not served to operation 2.
	open := sessionRequest(wire.Open, sessionA, frame)
	mustHandle(t, e, open)
	open.OperationScopeID, open.ProfileRef = 2, profileB.ProfileRef
	if response := e.Handle(context.Background(), open); response.Success {
		t.Fatal("operation 2 received operation 1's saved result")
	}
	// Each operation's rows carry its own lineage.
	for stateID := range store.Rows("beaconcrypt") {
		key, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(stateID, rowPrefix))
		la, lb := Lineage("beaconcrypt", 0, 1), Lineage("beaconcrypt", 0, 2)
		if bytes.Contains(key, la[:]) == bytes.Contains(key, lb[:]) {
			t.Fatalf("row %s does not belong to exactly one operation", stateID)
		}
	}
}

func TestStorageUsesTheRequestContext(t *testing.T) {
	type key struct{}
	store := mythicstore.New()
	store.CheckContext = func(ctx context.Context) error {
		if ctx.Value(key{}) != "request" {
			return errors.New("storage call without the request's context")
		}
		return nil
	}
	e := testEngine(t, Config{}, store, &fakeFactory{})
	ctx := context.WithValue(context.Background(), key{}, "request")
	profile := e.Handle(ctx, testRequest(wire.PrepareProfile, testOperation))
	if !profile.Success {
		t.Fatalf("prepare: %+v", profile.Error)
	}
	if response := e.Handle(context.Background(), beginRequest(profile, newFakeBeacon())); response.Success {
		t.Fatal("storage ran without the request's context")
	}
	adapter := newRowAdapter(store, "beaconcrypt")
	if err := adapter.Begin(); !errors.Is(err, errUnbound) {
		t.Fatalf("unbound adapter: %v", err)
	}
}

func TestAdapterCommitsReadsAsExpectationsAndRefusesUnreadWrites(t *testing.T) {
	store := mythicstore.New()
	adapter := newRowAdapter(store, "ns")
	adapter.bind(context.Background())
	write := func(read, write []byte) error {
		if err := adapter.Begin(); err != nil {
			return err
		}
		if read != nil {
			if _, err := adapter.Load(read); err != nil {
				return err
			}
		}
		if err := adapter.Store(write, []byte("value")); err != nil {
			_ = adapter.Rollback()
			return err
		}
		return adapter.Commit()
	}
	if err := write(nil, []byte("unread")); !errors.Is(err, errUnreadWrite) {
		t.Fatalf("unread write: %v", err)
	}
	if err := write([]byte("row"), []byte("row")); err != nil {
		t.Fatal(err)
	}
	stateID, _ := rowStateID([]byte("row"))
	if row := store.Rows("ns")[stateID]; row.Revision != 1 || string(row.StateBlob) != "value" {
		t.Fatalf("first write: %+v", row)
	}
	// A transaction that writes nothing sends nothing.
	store.ResetStats()
	if err := adapter.Begin(); err != nil {
		t.Fatal(err)
	}
	if value, err := adapter.Load([]byte("row")); err != nil || string(value) != "value" {
		t.Fatal(value, err)
	}
	if err := adapter.Commit(); err != nil || store.Stats().Commits != 0 {
		t.Fatalf("read-only transaction committed: %v %+v", err, store.Stats())
	}
	// While creating a server, a commit that would change a present row is
	// refused before it is sent.
	adapter.createOnly = true
	store.ResetStats()
	if err := write([]byte("row"), []byte("row")); !errors.Is(err, errCreateExisting) || store.Stats().Commits != 0 {
		t.Fatalf("creation over an existing row: %v %+v", err, store.Stats())
	}
	adapter.createOnly = false
	if _, err := rowStateID(make([]byte, maxRowKeyBytes+1)); err == nil {
		t.Fatal("oversized key accepted")
	}
	if id, err := rowStateID(make([]byte, maxRowKeyBytes)); err != nil || len(id) > wirecheck.MaxStateIDBytes || !validRowStateID(id) {
		t.Fatalf("largest key: %q %v", id, err)
	}
}

func TestRowsAreFoundAgainAfterRestart(t *testing.T) {
	store, factory := mythicstore.New(), &fakeFactory{}
	first := testEngine(t, Config{}, store, factory)
	profile := prepare(t, first, testOperation)
	beacon, session := begin(t, first, profile)
	mustHandle(t, first, sessionRequest(wire.Seal, session, []byte("before")))
	first.Close()

	restarted := testEngine(t, Config{}, store, factory)
	mustHandle(t, restarted, sessionRequest(wire.Open, session, beacon.frame([]byte("after"))))
	sealed := mustHandle(t, restarted, sessionRequest(wire.Seal, session, []byte("after")))
	if frame, _ := parseFakeFrame(sealed.Message, "FS"); frame.seq != 3 || factory.created != 1 {
		t.Fatalf("restart: sequence %d, identities %d", frame.seq, factory.created)
	}
	// A different namespace or server key ID is a different lineage.
	other := testEngine(t, Config{ServerKID: 9}, store, factory)
	requireFailure(t, other.Handle(context.Background(), sessionRequest(wire.Seal, session, []byte("x"))), "unavailable_session", wire.OutcomeRejected)
}

func TestConcurrentFirstProfilesCreateOneIdentity(t *testing.T) {
	store, factory := mythicstore.New(), &fakeFactory{}
	engines := []*Engine{testEngine(t, Config{}, store, factory), testEngine(t, Config{}, store, factory)}
	var wg sync.WaitGroup
	profiles := make([]wire.Response, 8)
	for i := range profiles {
		wg.Add(1)
		go func() {
			defer wg.Done()
			profiles[i] = engines[i%2].Handle(context.Background(), testRequest(wire.PrepareProfile, testOperation))
		}()
	}
	wg.Wait()
	for _, profile := range profiles {
		if !profile.Success || !bytes.Equal(profile.AgentConfig, profiles[0].AgentConfig) {
			t.Fatalf("concurrent profiles: %+v", profile.Error)
		}
	}
	if factory.created != 1 || len(store.Rows("beaconcrypt")) != 2 {
		t.Fatalf("identities=%d rows=%d", factory.created, len(store.Rows("beaconcrypt")))
	}
}

func TestRequestsWithoutAProvisionedOperationCreateNothing(t *testing.T) {
	store := mythicstore.New()
	e := testEngine(t, Config{}, store, &fakeFactory{})
	profile := wire.Response{OperationScopeID: testOperation, ProfileRef: profileRef(testOperation), Namespace: "beaconcrypt"}
	requireFailure(t, e.Handle(context.Background(), beginRequest(profile, newFakeBeacon())), "unavailable_profile", wire.OutcomeRejected)
	stateID, _ := rowStateID([]byte("anything"))
	session := wire.Response{OperationScopeID: testOperation, SessionRef: sessionRef(1), Namespace: "beaconcrypt", StateID: stateID}
	requireFailure(t, e.Handle(context.Background(), sessionRequest(wire.Seal, session, []byte("x"))), "unavailable_session", wire.OutcomeRejected)
	if len(store.Rows("beaconcrypt")) != 0 {
		t.Fatal("unprovisioned requests created rows")
	}
}

func TestRequestValidationBeforeStorage(t *testing.T) {
	store := mythicstore.New()
	e := testEngine(t, Config{}, store, &fakeFactory{})
	profile := prepare(t, e, testOperation)
	beacon, session := begin(t, e, profile)
	store.ResetStats()
	for name, mutate := range map[string]func(*wire.Request){
		"session ref":       func(r *wire.Request) { r.SessionRef = "peer:01" },
		"state ID":          func(r *wire.Request) { r.StateID = "other" },
		"namespace":         func(r *wire.Request) { r.Namespace = "other" },
		"profile":           func(r *wire.Request) { r.ProfileRef = profileRef(testOperation + 1) },
		"another peer":      func(r *wire.Request) { r.SessionRef = sessionRef(beacon.keyID + 1) },
		"oversized message": func(r *wire.Request) { r.Message = make([]byte, MaxProviderMessageBytes+1) },
	} {
		t.Run(name, func(t *testing.T) {
			request := sessionRequest(wire.Open, session, beacon.frame([]byte("x")))
			mutate(&request)
			if response := e.Handle(context.Background(), request); response.Success || response.Error.Outcome != wire.OutcomeRejected {
				t.Fatalf("invalid request accepted: %+v", response)
			}
		})
	}
	if stats := store.Stats(); stats.Commits != 0 {
		t.Fatalf("invalid requests committed: %+v", stats)
	}
	// A corrupted frame is an ordinary rejection that changes nothing.
	frame := beacon.frame([]byte("x"))
	frame[len(frame)-1] ^= 1
	requireFailure(t, e.Handle(context.Background(), sessionRequest(wire.Open, session, frame)), "authentication_failed", wire.OutcomeRejected)
	malformed := beginRequest(profile, newFakeBeacon())
	malformed.Message, _ = json.Marshal(map[string]string{"action": "staging", "session_id": "s", "data": base64.StdEncoding.EncodeToString([]byte("not a registration"))})
	requireFailure(t, e.Handle(context.Background(), malformed), "invalid_input", wire.OutcomeRejected)
	if stats := store.Stats(); stats.Commits != 0 {
		t.Fatalf("rejections committed: %+v", stats)
	}
}

func TestSealThatConsumesStateWithoutUsableOutputIsSaved(t *testing.T) {
	store := mythicstore.New()
	e := testEngine(t, Config{}, store, &fakeFactory{})
	profile := prepare(t, e, testOperation)
	_, session := begin(t, e, profile)
	// The fake's frame overhead makes this plaintext one byte too large.
	seal := sessionRequest(wire.Seal, session, make([]byte, MaxProviderMessageBytes-25))
	requireFailure(t, e.Handle(context.Background(), seal), "native_failure", wire.OutcomeRejected)
	requireFailure(t, e.Handle(context.Background(), seal), "native_failure", wire.OutcomeRejected)
	if row := store.Rows("beaconcrypt")[session.StateID]; row.Revision != 2 {
		t.Fatalf("consumed state was not saved exactly once: revision %d", row.Revision)
	}
	exact := sessionRequest(wire.Seal, session, make([]byte, MaxProviderMessageBytes-26))
	if sealed := mustHandle(t, e, exact); len(sealed.Message) != MaxProviderMessageBytes {
		t.Fatalf("maximum frame: %d bytes", len(sealed.Message))
	}
}

func TestEngineConfiguration(t *testing.T) {
	for _, config := range []Config{{Namespace: "bad namespace"}, {ResultRetentionSeconds: -1}} {
		if _, err := New(config, &fakeFactory{}, mythicstore.New()); err == nil {
			t.Fatalf("invalid configuration accepted: %+v", config)
		}
	}
	if _, err := New(Config{}, nil, mythicstore.New()); err == nil {
		t.Fatal("missing factory accepted")
	}
	e := testEngine(t, Config{}, mythicstore.New(), &fakeFactory{})
	e.Close()
	requireFailure(t, e.Handle(context.Background(), testRequest(wire.PrepareProfile, 1)), "owner_unavailable", wire.OutcomeUnresolved)
	if got := fmt.Sprint(e.Capabilities().ResultRetentionSeconds); got != "86400" {
		t.Fatalf("default retention %s", got)
	}
}

func TestBusyOperationRefusesQueuedRequestsWithinTheirBudget(t *testing.T) {
	store := mythicstore.New()
	e := testEngine(t, Config{}, store, &fakeFactory{})
	profile, other := prepare(t, e, testOperation), prepare(t, e, testOperation+1)
	_, session := begin(t, e, profile)

	// Hold the operation inside one request's commit.
	entered, proceed := make(chan struct{}), make(chan struct{})
	var proceedOnce sync.Once
	release := func() { proceedOnce.Do(func() { close(proceed) }) }
	// Released before the engine closes, which waits for the held request.
	t.Cleanup(release)
	var holding atomic.Bool
	store.BeforeCommit = func(wire.CommitRequest) {
		if holding.CompareAndSwap(false, true) {
			close(entered)
			<-proceed
		}
	}
	held := make(chan wire.Response, 1)
	go func() {
		held <- e.Handle(context.Background(), sessionRequest(wire.Seal, session, []byte("held")))
	}()
	<-entered

	// A queued request gives up after its admission limit, leaves the rest of
	// its budget unused, and touches neither storage nor the session. With
	// BEACONCRYPT_RPC_TIMEOUT's default budget the limit is maxAdmissionWait,
	// not half the budget, so the refusal reaches Mythic well within the 10
	// seconds it waits for each reply.
	const budget = 20 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	queued := sessionRequest(wire.Seal, session, []byte("queued"))
	before, start := store.Stats(), time.Now()
	response := e.Handle(ctx, queued)
	waited := time.Since(start)
	requireFailure(t, response, "busy", wire.OutcomeUnresolved)
	if err := wirecheck.Response(response, queued); !errors.Is(err, response.Error) {
		t.Fatalf("refusal is not a valid correlated failure: %v", err)
	}
	if waited < maxAdmissionWait || waited > maxAdmissionWait+time.Second || ctx.Err() != nil {
		t.Fatalf("refused after %s of a %s budget (context: %v)", waited, budget, ctx.Err())
	}
	if after := store.Stats(); after != before {
		t.Fatalf("a refused request used storage: %+v, was %+v", after, before)
	}
	expired, cancelExpired := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelExpired()
	requireFailure(t, e.Handle(expired, queued), "busy", wire.OutcomeUnresolved)

	// Another operation is not delayed.
	begin(t, e, other)

	release()
	if response := <-held; !response.Success {
		t.Fatalf("held request failed: %+v", response.Error)
	}
	// The refused request had no effect, so sending it again runs it once.
	mustHandle(t, e, queued)
}

// A request waits for half of the time it has left, and never so long that
// Mythic, which waits 10 seconds for each reply, would miss its refusal.
func TestAdmissionWaitIsHalfTheBudgetAndAtMostFiveSeconds(t *testing.T) {
	for remaining, want := range map[time.Duration]time.Duration{
		time.Second:      500 * time.Millisecond,
		2 * time.Second:  time.Second,
		8 * time.Second:  4 * time.Second,
		10 * time.Second: 5 * time.Second,
		20 * time.Second: 5 * time.Second,
		30 * time.Second: 5 * time.Second,
	} {
		if got := admissionWait(remaining); got != want {
			t.Errorf("admission wait with %s left is %s, want %s", remaining, got, want)
		}
	}
}

// storageHold stops a request at its first storage call until release is
// closed, so the request holds its operation meanwhile.
type storageHold struct {
	entered, release chan struct{}
	once, freed      sync.Once
}

func (h *storageHold) free() { h.freed.Do(func() { close(h.release) }) }

type storageHoldKey struct{}

func newStorageHold() *storageHold {
	return &storageHold{entered: make(chan struct{}), release: make(chan struct{})}
}

// unissuedTokenKey marks a request whose authorization context Mythic never
// issued, so storage refuses every call it makes.
type unissuedTokenKey struct{}

var errUnissuedToken = errors.New("invalid crypto storage request or authorization context")

func withUnissuedToken(ctx context.Context) context.Context {
	return context.WithValue(ctx, unissuedTokenKey{}, true)
}

// holdInStorage makes store stop each request whose context carries a
// storageHold, and then refuse it if its token was never issued. Call it
// after creating the engine: the holds are freed before the engine closes,
// which waits for every held operation.
func holdInStorage(t *testing.T, store *mythicstore.Store, holds ...*storageHold) {
	t.Cleanup(func() {
		for _, hold := range holds {
			hold.free()
		}
	})
	store.CheckContext = func(ctx context.Context) error {
		if hold, ok := ctx.Value(storageHoldKey{}).(*storageHold); ok {
			hold.once.Do(func() { close(hold.entered) })
			<-hold.release
		}
		if ctx.Value(unissuedTokenKey{}) != nil {
			return errUnissuedToken
		}
		return nil
	}
}

func operationEntries(e *Engine) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.operations)
}

func awaitWaiting(t *testing.T, e *Engine, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		e.mu.Lock()
		waiting := e.waiting
		e.mu.Unlock()
		if waiting == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d requests waiting, want %d", waiting, want)
		}
		time.Sleep(time.Millisecond)
	}
}

// Each waiting request holds a transport worker, so backlogs wait only within
// their places and the excess is refused at once: at most maxWaitingPerLane in
// one lane, maxWaitingPerOperation in one operation and MaxWaitingRequests in
// all. A request whose lane is free needs no place to wait, even when every
// place is taken and other lanes of its operation are busy.
func TestBusyLanesWaitOnlyWithinTheirPlaces(t *testing.T) {
	store := mythicstore.New()
	e := testEngine(t, Config{}, store, &fakeFactory{})
	busyLanes := []string{"op1", "1a", "1b", "2a", "2b", "op3"}
	holds := make([]*storageHold, len(busyLanes))
	for i := range holds {
		holds[i] = newStorageHold()
	}
	holdInStorage(t, store, holds...)
	profiles := []wire.Response{prepare(t, e, 1), prepare(t, e, 2)}
	// Each lane's requests: profiles for operations 1, 3 and 4, and seals for
	// three sessions of operation 1 and two of operation 2.
	lanes := map[string]func() wire.Request{}
	for _, operation := range []int{1, 3, 4} {
		lanes[fmt.Sprintf("op%d", operation)] = func() wire.Request { return testRequest(wire.PrepareProfile, operation) }
	}
	for _, name := range []string{"1a", "1b", "1c", "2a", "2b"} {
		_, session := begin(t, e, profiles[name[0]-'1'])
		lanes[name] = func() wire.Request { return sessionRequest(wire.Seal, session, []byte("tasking")) }
	}
	// Six lanes each run one request that stays inside its first storage
	// call: the profile lane and two sessions of operation 1, two sessions of
	// operation 2 and the profile lane of operation 3.
	holders := make(chan wire.Response, len(holds))
	for i, name := range busyLanes {
		go func() {
			holders <- e.Handle(context.WithValue(context.Background(), storageHoldKey{}, holds[i]), lanes[name]())
		}()
		<-holds[i].entered
	}
	results := make(chan wire.Response, 2*MaxWaitingRequests)
	send := func(lane string, count int) {
		for range count {
			go func() {
				// BEACONCRYPT_RPC_TIMEOUT's default budget.
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				results <- e.Handle(ctx, lanes[lane]())
			}()
		}
	}
	refusedAtOnce := func(count int) {
		t.Helper()
		for range count {
			select {
			case response := <-results:
				requireFailure(t, response, "busy", wire.OutcomeUnresolved)
			case <-time.After(2 * time.Second):
				t.Fatal("a request with no place to wait was not refused at once")
			}
		}
	}

	// A backlog in one lane takes that lane's places; the rest is refused.
	send("op1", maxWaitingPerLane+2)
	refusedAtOnce(2)
	awaitWaiting(t, e, maxWaitingPerLane)
	send("1a", maxWaitingPerLane)
	awaitWaiting(t, e, maxWaitingPerOperation)
	// Operation 1 has no place left, though lane 1b has no waiting request.
	send("1b", 1)
	refusedAtOnce(1)
	// Other operations take the remaining places.
	send("2a", maxWaitingPerLane)
	send("op3", maxWaitingPerLane)
	awaitWaiting(t, e, MaxWaitingRequests)
	// Operation 2 and lane 2b have places left, but none is free in all.
	send("2b", 1)
	refusedAtOnce(1)

	// Free lanes are served at once: another session of operation 1, whose
	// profile lane and two other sessions are busy, and an idle operation.
	for _, name := range []string{"1c", "op4"} {
		start := time.Now()
		mustHandle(t, e, lanes[name]())
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("a free lane waited %s behind busy ones", elapsed)
		}
	}
	select {
	case response := <-results:
		t.Fatalf("a waiting request finished while its lane was held: %+v", response.Error)
	default:
	}

	for _, hold := range holds {
		hold.free()
	}
	for range holds {
		if response := <-holders; !response.Success {
			t.Fatalf("held request failed: %+v", response.Error)
		}
	}
	// Every request that waited is served once its lane is free.
	for range MaxWaitingRequests {
		select {
		case response := <-results:
			if !response.Success {
				t.Fatalf("waiting request failed: %+v", response.Error)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a waiting request was not served after its lane became free")
		}
	}
	awaitWaiting(t, e, 0)
}

// Requests for different sessions of one operation do not wait for each
// other. An operation's registrations and profile requests wait for each
// other, because every registration writes the operation's allocator row, but
// not for its sessions.
func TestSessionsRunApartAndRegistrationsInTurn(t *testing.T) {
	store := mythicstore.New()
	e := testEngine(t, Config{}, store, &fakeFactory{})
	session, registration := newStorageHold(), newStorageHold()
	holdInStorage(t, store, session, registration)
	profile := prepare(t, e, testOperation)
	_, held := begin(t, e, profile)
	beacon, other := begin(t, e, profile)
	quickly := func(what string, run func()) {
		t.Helper()
		start := time.Now()
		run()
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("%s waited %s", what, elapsed)
		}
	}
	busy := func(request wire.Request) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		requireFailure(t, e.Handle(ctx, request), "busy", wire.OutcomeUnresolved)
	}

	// One session's request stays inside its first storage call.
	sessionDone := make(chan wire.Response, 1)
	go func() {
		sessionDone <- e.Handle(context.WithValue(context.Background(), storageHoldKey{}, session), sessionRequest(wire.Seal, held, []byte("held")))
	}()
	<-session.entered
	busy(sessionRequest(wire.Seal, held, []byte("queued")))
	quickly("another session's open", func() { mustHandle(t, e, sessionRequest(wire.Open, other, beacon.frame([]byte("status")))) })
	quickly("another session's seal", func() { mustHandle(t, e, sessionRequest(wire.Seal, other, []byte("tasking"))) })
	quickly("a registration", func() { begin(t, e, profile) })
	quickly("a profile", func() { prepare(t, e, testOperation) })

	// A registration stays inside its first storage call.
	registrationDone := make(chan wire.Response, 1)
	go func() {
		registrationDone <- e.Handle(context.WithValue(context.Background(), storageHoldKey{}, registration), beginRequest(profile, newFakeBeacon()))
	}()
	<-registration.entered
	queued := beginRequest(profile, newFakeBeacon())
	busy(queued)
	busy(testRequest(wire.PrepareProfile, testOperation))
	quickly("a session's seal beside a registration", func() { mustHandle(t, e, sessionRequest(wire.Seal, other, []byte("more tasking"))) })

	session.free()
	registration.free()
	for _, done := range []chan wire.Response{sessionDone, registrationDone} {
		if response := <-done; !response.Success {
			t.Fatalf("held request failed: %+v", response.Error)
		}
	}
	// The refused registration had no effect, so sending it again runs it.
	mustHandle(t, e, queued)
}

// A flood of forged frames on one route takes only that session's lane: the
// operation's other sessions are never refused as busy and lose no message.
func TestForgedFloodOnOneRouteDoesNotStarveOtherSessions(t *testing.T) {
	store := mythicstore.New()
	e := testEngine(t, Config{}, store, &fakeFactory{})
	profile := prepare(t, e, testOperation)
	target, flooded := begin(t, e, profile)
	victim, session := begin(t, e, profile)
	forged := target.frame([]byte("forged"))
	forged[len(forged)-1] ^= 1
	stop := make(chan struct{})
	var flooders sync.WaitGroup
	var refused, busy atomic.Int64
	for range 24 {
		flooders.Add(1)
		go func() {
			defer flooders.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
				response := e.Handle(ctx, sessionRequest(wire.Open, flooded, forged))
				cancel()
				switch {
				case response.Success:
					t.Error("a forged frame was accepted")
				case response.Error.Code == "busy":
					busy.Add(1)
				default:
					refused.Add(1)
				}
			}
		}()
	}
	for i := range 200 {
		text := fmt.Sprintf("message %d", i)
		if opened := mustHandle(t, e, sessionRequest(wire.Open, session, victim.frame([]byte(text)))); string(opened.Message) != text {
			t.Fatalf("open %d returned %q", i, opened.Message)
		}
		if sealed := mustHandle(t, e, sessionRequest(wire.Seal, session, []byte(text))); openPayload(t, sealed.Message) != text {
			t.Fatalf("seal %d lost its plaintext", i)
		}
	}
	close(stop)
	flooders.Wait()
	if refused.Load() == 0 {
		t.Fatal("the flood never reached its session")
	}
	t.Logf("flood: %d frames rejected, %d refused as busy", refused.Load(), busy.Load())
	// The flooded session still works.
	mustHandle(t, e, sessionRequest(wire.Open, flooded, target.frame([]byte("genuine"))))
}

// Each request runs on a server of its own, opened when no idle one is left.
// An operation keeps at most maxIdleServers open between requests, and
// closing the engine closes them all.
func TestServersArePooledPerOperationAndClosedWithTheEngine(t *testing.T) {
	store, factory := mythicstore.New(), &fakeFactory{}
	e := testEngine(t, Config{}, store, factory)
	profile := prepare(t, e, testOperation)
	sessions := make([]wire.Response, maxIdleServers+3)
	for i := range sessions {
		_, sessions[i] = begin(t, e, profile)
	}
	if live := factory.liveServers(); live != 1 {
		t.Fatalf("%d servers open after requests in turn, want 1", live)
	}
	holds := make([]*storageHold, len(sessions))
	for i := range holds {
		holds[i] = newStorageHold()
	}
	holdInStorage(t, store, holds...)
	done := make(chan wire.Response, len(sessions))
	for i, session := range sessions {
		go func() {
			done <- e.Handle(context.WithValue(context.Background(), storageHoldKey{}, holds[i]), sessionRequest(wire.Seal, session, []byte("tasking")))
		}()
		<-holds[i].entered
	}
	for _, hold := range holds {
		hold.free()
	}
	for range sessions {
		if response := <-done; !response.Success {
			t.Fatalf("concurrent seal failed: %+v", response.Error)
		}
	}
	// More servers ran at once than stay open.
	if live := factory.liveServers(); live != maxIdleServers {
		t.Fatalf("%d servers stay open, want %d", live, maxIdleServers)
	}
	mustHandle(t, e, sessionRequest(wire.Seal, sessions[0], []byte("on an idle server")))
	if live := factory.liveServers(); live != maxIdleServers {
		t.Fatalf("a request on an idle server left %d servers open", live)
	}
	e.Close()
	if live := factory.liveServers(); live != 0 {
		t.Fatalf("%d servers open after Close", live)
	}
}

// Sessions of one operation exchange messages at once while registrations go
// on beside them; every step succeeds exactly once, with no storage conflict.
func TestConcurrentSessionsAndRegistrationsOfOneOperation(t *testing.T) {
	store := mythicstore.New()
	e := testEngine(t, Config{}, store, &fakeFactory{})
	profile := prepare(t, e, testOperation)
	const sessions, steps, registrations = 12, 40, 20
	type peer struct {
		beacon  *fakeBeacon
		session wire.Response
	}
	peers := make([]peer, sessions)
	for i := range peers {
		peers[i].beacon, peers[i].session = begin(t, e, profile)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range registrations {
			if response := e.Handle(context.Background(), beginRequest(profile, newFakeBeacon())); !response.Success {
				t.Errorf("registration beside sessions failed: %+v", response.Error)
				return
			}
		}
	}()
	for worker, p := range peers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range steps {
				text := fmt.Sprintf("%d/%d", worker, i)
				opened := e.Handle(context.Background(), sessionRequest(wire.Open, p.session, p.beacon.frame([]byte(text))))
				if !opened.Success || string(opened.Message) != text {
					t.Errorf("open %s: %q %+v", text, opened.Message, opened.Error)
					return
				}
				sealed := e.Handle(context.Background(), sessionRequest(wire.Seal, p.session, []byte(text)))
				if frame, ok := parseFakeFrame(sealed.Message, "FS"); !sealed.Success || !ok || string(frame.payload) != text {
					t.Errorf("seal %s: %+v", text, sealed.Error)
					return
				}
			}
		}()
	}
	wg.Wait()
	// The identity, the allocator, and per registration a replay marker and a
	// peer row.
	if rows := len(store.Rows("beaconcrypt")); rows != 2+2*(sessions+registrations) {
		t.Fatalf("%d rows after %d registrations", rows, sessions+registrations)
	}
	// The registration reply was each session's first message from the server.
	for _, p := range peers {
		var state struct{ Sent, Received uint64 }
		if err := json.Unmarshal(store.Rows("beaconcrypt")[p.session.StateID].StateBlob, &state); err != nil || state.Sent != 1+steps || state.Received != steps {
			t.Fatalf("session %s state %+v (%v)", p.session.SessionRef, state, err)
		}
	}
}

// Mythic validates a request's authorization context only through the
// request's storage calls, so every successful request makes one, including a
// profile for an operation whose server is already open. A request that
// storage refuses leaves no operation entry behind.
func TestStorageAuthorizesEveryRequestAndRefusedRequestsLeaveNothing(t *testing.T) {
	store := mythicstore.New()
	e := testEngine(t, Config{}, store, &fakeFactory{})
	holdInStorage(t, store)
	profile := prepare(t, e, testOperation)
	beacon, session := begin(t, e, profile)
	forged := withUnissuedToken(context.Background())
	rows := len(store.Rows("beaconcrypt"))

	store.ResetStats()
	requireFailure(t, e.Handle(forged, testRequest(wire.PrepareProfile, testOperation)), "owner_unavailable", wire.OutcomeUnresolved)
	again := mustHandle(t, e, testRequest(wire.PrepareProfile, testOperation))
	if stats := store.Stats(); stats.Loads != 1 || stats.Commits != 0 || !bytes.Equal(again.AgentConfig, profile.AgentConfig) {
		t.Fatalf("profile for an open server: %+v", stats)
	}
	for _, request := range []wire.Request{beginRequest(profile, newFakeBeacon()), sessionRequest(wire.Open, session, beacon.frame([]byte("x"))), sessionRequest(wire.Seal, session, []byte("x"))} {
		if response := e.Handle(forged, request); response.Success {
			t.Fatalf("%s with a token Mythic never issued succeeded", request.Method)
		}
	}

	// Requests for other operations: refused by storage, or accepted but
	// finding no identity to open.
	unprovisioned := func(operation int) []wire.Request {
		profile := wire.Response{OperationScopeID: operation, ProfileRef: profileRef(operation), Namespace: "beaconcrypt"}
		other := session
		other.OperationScopeID, other.ProfileRef = operation, profile.ProfileRef
		return []wire.Request{testRequest(wire.PrepareProfile, operation), beginRequest(profile, newFakeBeacon()), sessionRequest(wire.Seal, other, []byte("x"))}
	}
	for operation := 100; operation < 150; operation++ {
		for _, request := range unprovisioned(operation) {
			if response := e.Handle(forged, request); response.Success {
				t.Fatalf("%s with a token Mythic never issued succeeded", request.Method)
			}
		}
		for _, request := range unprovisioned(operation)[1:] {
			if response := e.Handle(context.Background(), request); response.Success {
				t.Fatalf("%s for an operation without an identity succeeded", request.Method)
			}
		}
	}
	if entries := operationEntries(e); entries != 1 {
		t.Fatalf("%d operation entries remain, want only the open operation's", entries)
	}
	if after := len(store.Rows("beaconcrypt")); after != rows {
		t.Fatalf("refused requests changed the rows: %d -> %d", rows, after)
	}
}

// A request that leaves a lane must not remove the lane or its operation's
// entry while another request waits in it: that request would then run beside
// a third one that found a new lane with a free gate.
func TestOperationEntryOutlivesRequestsWaitingForIt(t *testing.T) {
	store := mythicstore.New()
	e := testEngine(t, Config{}, store, &fakeFactory{})
	refused, waiting := newStorageHold(), newStorageHold()
	holdInStorage(t, store, refused, waiting)

	// A request that storage refuses holds the operation inside its first
	// storage call while another waits for it.
	first, second := make(chan wire.Response, 1), make(chan wire.Response, 1)
	go func() {
		first <- e.Handle(withUnissuedToken(context.WithValue(context.Background(), storageHoldKey{}, refused)), testRequest(wire.PrepareProfile, testOperation))
	}()
	<-refused.entered
	go func() {
		second <- e.Handle(context.WithValue(context.Background(), storageHoldKey{}, waiting), testRequest(wire.PrepareProfile, testOperation))
	}()
	awaitWaiting(t, e, 1)

	// The refused request ends; the waiting one takes the operation and stops
	// in its own storage call.
	refused.free()
	requireFailure(t, <-first, "owner_unavailable", wire.OutcomeUnresolved)
	<-waiting.entered
	if entries := operationEntries(e); entries != 1 {
		t.Fatalf("%d operation entries while a request holds the operation", entries)
	}
	// The operation is still held, so a third request waits and is refused.
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	requireFailure(t, e.Handle(ctx, testRequest(wire.PrepareProfile, testOperation)), "busy", wire.OutcomeUnresolved)

	waiting.free()
	if response := <-second; !response.Success {
		t.Fatalf("waiting request failed: %+v", response.Error)
	}
	awaitWaiting(t, e, 0)
}
