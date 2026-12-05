package native

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"testing"

	beaconcrypt "github.com/0xd6cb6d73/beaconcrypt/go"
	"github.com/0xd6cb6d73/mythic-beaconcrypt/internal/engine"
	"github.com/0xd6cb6d73/mythic-beaconcrypt/internal/testsupport/mythicstore"
	"github.com/0xd6cb6d73/mythic-beaconcrypt/internal/wirecheck"
	wire "github.com/MythicMeta/MythicContainer/cryptoproviderstructs"
	"github.com/google/uuid"
)

// These tests run the engine against the real Beaconcrypt library and an
// in-memory model of Mythic's storage RPC.

const nativeNamespace = "beaconcrypt"

func newNativeEngine(t *testing.T, store *mythicstore.Store, config engine.Config) *engine.Engine {
	t.Helper()
	e, err := engine.New(config, Factory{}, store)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	return e
}

func nativeRequest(method string, operation int) wire.Request {
	return wire.Request{APIVersion: wire.APIVersion, RequestID: uuid.NewString(), OperationScopeID: operation, Method: method, Scheme: engine.Scheme, AuthContext: "auth-context"}
}

func nativeHandle(t *testing.T, e *engine.Engine, request wire.Request) wire.Response {
	t.Helper()
	response := e.Handle(context.Background(), request)
	if err := wirecheck.Response(response, request); err != nil || !response.Success {
		t.Fatalf("%s failed: %+v (%v)", request.Method, response.Error, err)
	}
	return response
}

func requireNativeFailure(t *testing.T, response wire.Response, code, outcome string) {
	t.Helper()
	if response.Success || response.Error == nil || response.Error.Code != code || response.Error.Outcome != outcome || len(response.Message) != 0 {
		t.Fatalf("response error %+v, want %s/%s", response.Error, code, outcome)
	}
}

type nativeProfile struct {
	response  wire.Response
	serverKID uint64
	pk, mldsa []byte
}

func nativePrepare(t *testing.T, e *engine.Engine, operation int) nativeProfile {
	t.Helper()
	response := nativeHandle(t, e, nativeRequest(wire.PrepareProfile, operation))
	var material struct {
		Version   int    `json:"version"`
		ServerKID string `json:"server_kid"`
		PK        []byte `json:"server_public_key"`
		MLDSA     []byte `json:"server_mldsa_public_key"`
	}
	if err := json.Unmarshal(response.AgentConfig, &material); err != nil || material.Version != 2 {
		t.Fatalf("profile material: %v", err)
	}
	kid, err := strconv.ParseUint(material.ServerKID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return nativeProfile{response: response, serverKID: kid, pk: material.PK, mldsa: material.MLDSA}
}

func nativeBeginRequest(t *testing.T, profile nativeProfile) (*beaconcrypt.Beacon, wire.Request) {
	t.Helper()
	client, err := beaconcrypt.NewBeacon(profile.serverKID, profile.pk, profile.mldsa)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	registration, err := client.GenerateRegistration()
	if err != nil {
		t.Fatal(err)
	}
	request := nativeRequest(wire.BeginSession, profile.response.OperationScopeID)
	request.ProfileRef, request.Namespace, request.StateID = profile.response.ProfileRef, profile.response.Namespace, profile.response.StateID
	request.PayloadUUID, request.NextUUID = uuid.NewString(), uuid.NewString()
	request.Message, _ = json.Marshal(map[string]string{"action": "staging", "session_id": uuid.NewString(), "data": base64.StdEncoding.EncodeToString(registration)})
	return client, request
}

// completeRegistration gives the beacon the registration reply.
func completeRegistration(t *testing.T, client *beaconcrypt.Beacon, request wire.Request, session wire.Response) {
	t.Helper()
	var outer struct {
		UUID string `json:"uuid"`
		Data []byte `json:"data"`
	}
	if err := json.Unmarshal(session.Message, &outer); err != nil || outer.UUID != request.NextUUID {
		t.Fatalf("staging wrapper: %v", err)
	}
	initial, err := client.ProcessInitialMessage(outer.Data)
	if err != nil {
		t.Fatal(err)
	}
	var authenticated struct {
		UUID string `json:"uuid"`
	}
	if err := json.Unmarshal(initial, &authenticated); err != nil || authenticated.UUID != request.NextUUID {
		t.Fatalf("authenticated next route: %s %v", initial, err)
	}
}

func nativeBegin(t *testing.T, e *engine.Engine, profile nativeProfile) (*beaconcrypt.Beacon, wire.Response) {
	t.Helper()
	client, request := nativeBeginRequest(t, profile)
	session := nativeHandle(t, e, request)
	completeRegistration(t, client, request, session)
	return client, session
}

func nativeSessionRequest(method string, session wire.Response, message []byte) wire.Request {
	request := nativeRequest(method, session.OperationScopeID)
	request.ProfileRef, request.SessionRef, request.Namespace, request.StateID, request.Message = session.ProfileRef, session.SessionRef, session.Namespace, session.StateID, message
	return request
}

func nativeOpen(t *testing.T, e *engine.Engine, client *beaconcrypt.Beacon, session wire.Response, plaintext string) wire.Request {
	t.Helper()
	frame, err := client.EncryptToServer([]byte(plaintext))
	if err != nil {
		t.Fatal(err)
	}
	request := nativeSessionRequest(wire.Open, session, frame)
	if opened := nativeHandle(t, e, request); string(opened.Message) != plaintext {
		t.Fatalf("open returned %q", opened.Message)
	}
	return request
}

func nativeSeal(t *testing.T, e *engine.Engine, client *beaconcrypt.Beacon, session wire.Response, plaintext string) wire.Request {
	t.Helper()
	request := nativeSessionRequest(wire.Seal, session, []byte(plaintext))
	sealed := nativeHandle(t, e, request)
	if opened, err := client.DecryptServerMessage(sealed.Message); err != nil || string(opened) != plaintext {
		t.Fatalf("beacon decrypt: %q %v", opened, err)
	}
	return request
}

func TestRowEngineProtocolAndRestart(t *testing.T) {
	store := mythicstore.New()
	owner := newNativeEngine(t, store, engine.Config{ServerKID: 19})
	profile := nativePrepare(t, owner, 3)
	first, firstSession := nativeBegin(t, owner, profile)
	second, secondSession := nativeBegin(t, owner, profile)
	if firstSession.SessionRef != "peer:20" || secondSession.SessionRef != "peer:21" {
		t.Fatalf("session references %s %s", firstSession.SessionRef, secondSession.SessionRef)
	}
	ciphertext, err := second.EncryptToServer([]byte{0, 255, 128, '\n'})
	if err != nil {
		t.Fatal(err)
	}
	before := store.Rows(nativeNamespace)
	requireNativeFailure(t, owner.Handle(context.Background(), nativeSessionRequest(wire.Open, firstSession, ciphertext)), "route_mismatch", wire.OutcomeRejected)
	if after := store.Rows(nativeNamespace); len(after) != len(before) || after[secondSession.StateID].Revision != before[secondSession.StateID].Revision {
		t.Fatal("wrong route reached native state")
	}
	if opened := nativeHandle(t, owner, nativeSessionRequest(wire.Open, secondSession, ciphertext)); !bytes.Equal(opened.Message, []byte{0, 255, 128, '\n'}) {
		t.Fatal("correct route lost plaintext")
	}
	seal := nativeSessionRequest(wire.Seal, firstSession, []byte("tasking"))
	sealed := nativeHandle(t, owner, seal)
	if plaintext, err := first.DecryptServerMessage(sealed.Message); err != nil || string(plaintext) != "tasking" {
		t.Fatalf("beacon could not decrypt: %v", err)
	}
	owner.Close()

	restarted := newNativeEngine(t, store, engine.Config{ServerKID: 19})
	seal.AuthContext = "renewed"
	if replayed := nativeHandle(t, restarted, seal); !bytes.Equal(replayed.Message, sealed.Message) {
		t.Fatal("restart did not keep the exact sealed result")
	}
	valid, err := first.EncryptToServer([]byte("survives a corrupted frame"))
	if err != nil {
		t.Fatal(err)
	}
	corrupted := bytes.Clone(valid)
	corrupted[len(corrupted)-1] ^= 1
	requireNativeFailure(t, restarted.Handle(context.Background(), nativeSessionRequest(wire.Open, firstSession, corrupted)), "authentication_failed", wire.OutcomeRejected)
	if opened := nativeHandle(t, restarted, nativeSessionRequest(wire.Open, firstSession, valid)); string(opened.Message) != "survives a corrupted frame" {
		t.Fatal("rejection consumed the valid frame")
	}
	nativeSeal(t, restarted, second, secondSession, "after restart")
}

// Sessions of one operation exchange messages at once, each request on a row
// server of its own over the same rows, while registrations go on beside
// them. Every frame opens exactly once and every sealed message decrypts.
func TestRowEngineConcurrentSessionsOfOneOperation(t *testing.T) {
	store := mythicstore.New()
	e := newNativeEngine(t, store, engine.Config{})
	profile := nativePrepare(t, e, 1)
	const sessions, steps, registrations = 6, 25, 6
	clients := make([]*beaconcrypt.Beacon, sessions)
	bindings := make([]wire.Response, sessions)
	for i := range clients {
		clients[i], bindings[i] = nativeBegin(t, e, profile)
	}
	type registration struct {
		client  *beaconcrypt.Beacon
		request wire.Request
		session wire.Response
	}
	pending := make([]registration, registrations)
	for i := range pending {
		pending[i].client, pending[i].request = nativeBeginRequest(t, profile)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range pending {
			pending[i].session = e.Handle(context.Background(), pending[i].request)
			if !pending[i].session.Success {
				t.Errorf("registration beside sessions failed: %+v", pending[i].session.Error)
			}
		}
	}()
	for i, client := range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for step := range steps {
				text := fmt.Sprintf("%d/%d", i, step)
				frame, err := client.EncryptToServer([]byte(text))
				if err != nil {
					t.Errorf("beacon encrypt: %v", err)
					return
				}
				opened := e.Handle(context.Background(), nativeSessionRequest(wire.Open, bindings[i], frame))
				if !opened.Success || string(opened.Message) != text {
					t.Errorf("open %s: %q %+v", text, opened.Message, opened.Error)
					return
				}
				sealed := e.Handle(context.Background(), nativeSessionRequest(wire.Seal, bindings[i], []byte(text)))
				if !sealed.Success {
					t.Errorf("seal %s: %+v", text, sealed.Error)
					return
				}
				if plaintext, err := client.DecryptServerMessage(sealed.Message); err != nil || string(plaintext) != text {
					t.Errorf("beacon decrypt %s: %q %v", text, plaintext, err)
					return
				}
				// A frame already opened is refused when sent again under a
				// new request.
				if replay := e.Handle(context.Background(), nativeSessionRequest(wire.Open, bindings[i], frame)); replay.Success {
					t.Errorf("replayed frame %s opened again", text)
					return
				}
			}
		}()
	}
	wg.Wait()
	if t.Failed() {
		return
	}
	for _, r := range pending {
		completeRegistration(t, r.client, r.request, r.session)
		nativeOpen(t, e, r.client, r.session, "registered beside sessions")
		nativeSeal(t, e, r.client, r.session, "tasking")
	}
}

// Each open and seal makes one get_result, one load and one commit, and reads
// and writes one peer row, whether the operation has one session or many.
func TestRowEngineStorageCostIsConstantAsSessionsGrow(t *testing.T) {
	store := mythicstore.New()
	e := newNativeEngine(t, store, engine.Config{})
	profile := nativePrepare(t, e, 1)
	client, session := nativeBegin(t, e, profile)
	type cost struct{ open, seal mythicstore.Stats }
	measure := func() cost {
		store.ResetStats()
		nativeOpen(t, e, client, session, "status")
		open := store.Stats()
		store.ResetStats()
		nativeSeal(t, e, client, session, "tasking")
		return cost{open, store.Stats()}
	}
	baseline := measure()
	for _, sessions := range []int{10, 100} {
		for len(store.Rows(nativeNamespace)) < 2+2*sessions {
			nativeBegin(t, e, profile)
		}
		got := measure()
		t.Logf("%d sessions: open %+v; seal %+v", sessions, got.open, got.seal)
		for name, pair := range map[string][2]mythicstore.Stats{"open": {baseline.open, got.open}, "seal": {baseline.seal, got.seal}} {
			base, now := pair[0], pair[1]
			if now.Loads != 1 || now.Commits != 1 || now.Lookups != 1 || now.Loads != base.Loads {
				t.Fatalf("%s storage calls with %d sessions: %+v", name, sessions, now)
			}
			// A peer row's size varies by a few tens of bytes with its counters.
			// The wire carries the row that was read and the row that was
			// written, both in base64, so it varies by more. Neither depends on
			// how many other sessions exist: touching one more peer row would
			// add about 800 state bytes and over 1,000 wire bytes.
			const stateTolerance, wireTolerance = 128, 512
			for _, change := range []struct{ delta, tolerance int }{
				{now.StateBytesRead - base.StateBytesRead, stateTolerance},
				{now.StateBytesWritten - base.StateBytesWritten, stateTolerance},
				{now.WireBytes - base.WireBytes, wireTolerance},
			} {
				if change.delta > change.tolerance || change.delta < -change.tolerance {
					t.Fatalf("%s storage bytes grew with %d sessions: %+v then %+v", name, sessions, base, now)
				}
			}
			if now.StateBytesRead > 1024 || now.StateBytesWritten > 1024 {
				t.Fatalf("%s moved more than one peer row: %+v", name, now)
			}
		}
	}
}

func TestRowEngineTwentyThousandSealsAcrossRestart(t *testing.T) {
	if testing.Short() {
		t.Skip("long run")
	}
	store := mythicstore.New()
	e := newNativeEngine(t, store, engine.Config{})
	profile := nativePrepare(t, e, 1)
	client, session := nativeBegin(t, e, profile)
	seal := func(e *engine.Engine, i int) {
		plaintext := "message " + strconv.Itoa(i)
		sealed := nativeHandle(t, e, nativeSessionRequest(wire.Seal, session, []byte(plaintext)))
		if opened, err := client.DecryptServerMessage(sealed.Message); err != nil || string(opened) != plaintext {
			t.Fatalf("seal %d: %q %v", i, opened, err)
		}
	}
	for i := range 10000 {
		seal(e, i)
	}
	e.Close()
	rows := len(store.Rows(nativeNamespace))
	peerBefore := store.Rows(nativeNamespace)[session.StateID]
	restarted := newNativeEngine(t, store, engine.Config{})
	for i := 10000; i < 20000; i++ {
		seal(restarted, i)
	}
	peer := store.Rows(nativeNamespace)[session.StateID]
	t.Logf("peer row %d bytes after 10,000 seals, %d after 20,000", len(peerBefore.StateBlob), len(peer.StateBlob))
	// The peer row only widens with its counters' encoding.
	if len(store.Rows(nativeNamespace)) != rows || peer.Revision != 20001 || len(peer.StateBlob) > len(peerBefore.StateBlob)+32 {
		t.Fatalf("rows=%d->%d revision=%d peer bytes %d->%d", rows, len(store.Rows(nativeNamespace)), peer.Revision, len(peerBefore.StateBlob), len(peer.StateBlob))
	}
	nativeOpen(t, restarted, client, session, "agent still talks")
}

func TestRowEngineReplaysAreRejectedAfterResultDeletion(t *testing.T) {
	store := mythicstore.New()
	e := newNativeEngine(t, store, engine.Config{})
	profile := nativePrepare(t, e, 1)
	client, register := nativeBeginRequest(t, profile)
	session := nativeHandle(t, e, register)
	completeRegistration(t, client, register, session)
	open := nativeOpen(t, e, client, session, "opened once")

	store.DeleteResults()
	store.ResetStats()
	for _, sameID := range []bool{true, false} {
		replay, registration := open, register
		if !sameID {
			replay.RequestID, registration.RequestID = uuid.NewString(), uuid.NewString()
		}
		requireNativeFailure(t, e.Handle(context.Background(), replay), "authentication_failed", wire.OutcomeRejected)
		requireNativeFailure(t, e.Handle(context.Background(), registration), "registration_refused", wire.OutcomeRejected)
	}
	if stats := store.Stats(); stats.Commits != 0 {
		t.Fatalf("rejected replays committed: %+v", stats)
	}
	nativeOpen(t, e, client, session, "session continues")
	nativeSeal(t, e, client, session, "both directions")
}

func TestRowEngineLostAcknowledgementIsReconciled(t *testing.T) {
	store := mythicstore.New()
	e := newNativeEngine(t, store, engine.Config{})
	profile := nativePrepare(t, e, 1)
	client, session := nativeBegin(t, e, profile)

	store.LoseNextCommitAcknowledgement()
	store.ResetStats()
	seal := nativeSeal(t, e, client, session, "acknowledgement lost")
	if stats := store.Stats(); stats.Commits != 1 || stats.Lookups != 2 {
		t.Fatalf("seal was not reconciled through get_result: %+v", stats)
	}
	first := nativeHandle(t, e, seal)
	if again := nativeHandle(t, e, seal); !bytes.Equal(first.Message, again.Message) {
		t.Fatal("retry changed the reconciled result")
	}

	frame, err := client.EncryptToServer([]byte("open acknowledgement lost"))
	if err != nil {
		t.Fatal(err)
	}
	open := nativeSessionRequest(wire.Open, session, frame)
	store.LoseNextCommitAcknowledgement()
	if opened := nativeHandle(t, e, open); string(opened.Message) != "open acknowledgement lost" {
		t.Fatal("open was not reconciled")
	}
	// The frame is consumed; its retry is answered from the saved result.
	if opened := nativeHandle(t, e, open); string(opened.Message) != "open acknowledgement lost" {
		t.Fatal("open retry lost its saved plaintext")
	}
	nativeSeal(t, e, client, session, "ratchets agree")
	nativeOpen(t, e, client, session, "in both directions")
}

func TestRowEngineInterruptedRegistrationIsRejectedOnRetry(t *testing.T) {
	store := mythicstore.New()
	e := newNativeEngine(t, store, engine.Config{})
	profile := nativePrepare(t, e, 1)
	_, request := nativeBeginRequest(t, profile)
	store.BeforeCommit = func(commit wire.CommitRequest) {
		if commit.Result != nil {
			store.BeforeCommit = nil
			store.FailNextCommit(errors.New("connection reset"))
		}
	}
	requireNativeFailure(t, e.Handle(context.Background(), request), "storage_unavailable", wire.OutcomeUnresolved)
	rows := len(store.Rows(nativeNamespace))
	requireNativeFailure(t, e.Handle(context.Background(), request), "registration_refused", wire.OutcomeRejected)
	if got := len(store.Rows(nativeNamespace)); got != rows || got != 3 {
		t.Fatalf("rows after the interrupted registration: %d then %d; want identity, allocator and marker", rows, got)
	}
	// A fresh registration from the beacon succeeds.
	client, session := nativeBegin(t, e, profile)
	nativeSeal(t, e, client, session, "registered again")
}

func TestRowEngineOperationsDoNotSeeEachOthersRows(t *testing.T) {
	store := mythicstore.New()
	e := newNativeEngine(t, store, engine.Config{})
	profileA, profileB := nativePrepare(t, e, 1), nativePrepare(t, e, 2)
	if bytes.Equal(profileA.pk, profileB.pk) || profileA.response.StateID == profileB.response.StateID {
		t.Fatal("operations share an identity")
	}
	clientA, sessionA := nativeBegin(t, e, profileA)
	_, sessionB := nativeBegin(t, e, profileB)
	if sessionA.SessionRef != sessionB.SessionRef || sessionA.StateID == sessionB.StateID {
		t.Fatal("expected the same key ID in two separate lineages")
	}
	before := store.Rows(nativeNamespace)[sessionA.StateID]
	frame, err := clientA.EncryptToServer([]byte("for operation 1"))
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{wire.Open, wire.Seal} {
		foreign := nativeSessionRequest(method, sessionA, frame)
		foreign.OperationScopeID, foreign.ProfileRef = 2, profileB.response.ProfileRef
		requireNativeFailure(t, e.Handle(context.Background(), foreign), "unavailable_session", wire.OutcomeRejected)
	}
	if after := store.Rows(nativeNamespace)[sessionA.StateID]; after.Revision != before.Revision {
		t.Fatal("operation 2 changed operation 1's session")
	}
	if opened := nativeHandle(t, e, nativeSessionRequest(wire.Open, sessionA, frame)); string(opened.Message) != "for operation 1" {
		t.Fatal("operation 1 could not open its own frame")
	}
}

// The advertised message limit is Beaconcrypt's complete frame bound, in both
// directions; one byte more is an unchanged rejection.
func TestRowEngineCompleteFrameLimit(t *testing.T) {
	store := mythicstore.New()
	e := newNativeEngine(t, store, engine.Config{})
	profile := nativePrepare(t, e, 1)
	client, session := nativeBegin(t, e, profile)
	if engine.MaxProviderMessageBytes != beaconcrypt.MaxMessageSize {
		t.Fatalf("provider limit %d differs from the library's %d", engine.MaxProviderMessageBytes, beaconcrypt.MaxMessageSize)
	}
	// The first ordinary server frame has sequence 2 and sender key ID 0, both
	// one byte; the ciphertext adds a 16-byte tag and 64-byte commitment.
	header := appendCBORArgument([]byte{0x85, 1, 2, 2, 0}, 2, uint64(beaconcrypt.MaxMessageSize))
	maximum := beaconcrypt.MaxMessageSize - len(header) - 16 - 64
	plaintext := bytes.Repeat([]byte{0xa5}, maximum+1)
	before := store.Rows(nativeNamespace)[session.StateID]
	requireNativeFailure(t, e.Handle(context.Background(), nativeSessionRequest(wire.Seal, session, plaintext)), "send_rejected", wire.OutcomeRejected)
	if after := store.Rows(nativeNamespace)[session.StateID]; after.Revision != before.Revision {
		t.Fatal("oversize send changed the session row")
	}
	sealed := nativeHandle(t, e, nativeSessionRequest(wire.Seal, session, plaintext[:maximum]))
	if len(sealed.Message) != beaconcrypt.MaxMessageSize {
		t.Fatalf("maximum server frame is %d bytes", len(sealed.Message))
	}
	if opened, err := client.DecryptServerMessage(sealed.Message); err != nil || !bytes.Equal(opened, plaintext[:maximum]) {
		t.Fatalf("beacon decrypt of the maximum frame: %v", err)
	}
	packet, err := client.EncryptToServer(plaintext[:maximum])
	if err != nil || len(packet) != beaconcrypt.MaxMessageSize {
		t.Fatalf("maximum client frame: %d %v", len(packet), err)
	}
	if opened := nativeHandle(t, e, nativeSessionRequest(wire.Open, session, packet)); !bytes.Equal(opened.Message, plaintext[:maximum]) {
		t.Fatal("maximum client frame lost plaintext")
	}
}
