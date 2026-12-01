package native

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"

	beaconcrypt "github.com/0xd6cb6d73/beaconcrypt/go"
)

// These tests pin the behaviour of the pinned Beaconcrypt row API that the
// provider relies on. They use the library directly, with a map-backed store
// that logs each call and can fail a commit before or after applying it.

var errProbeCommit = errors.New("probe commit failed")

type probeStore struct {
	rows    map[string][]byte
	pending map[string][]byte
	log     []string
	// failBefore fails the next commit without applying it; failAfter applies
	// it and then reports failure, as a lost acknowledgement does.
	failBefore, failAfter bool
	commits               int
}

func newProbeStore() *probeStore { return &probeStore{rows: map[string][]byte{}} }

func (s *probeStore) Begin() error {
	s.pending = maps.Clone(s.rows)
	s.log = append(s.log, "begin")
	return nil
}

func (s *probeStore) Load(key []byte) ([]byte, error) {
	value, ok := s.pending[string(key)]
	if !ok {
		s.log = append(s.log, "load-absent "+probeKey(key))
		return nil, nil
	}
	s.log = append(s.log, fmt.Sprintf("load %s %d", probeKey(key), len(value)))
	return bytes.Clone(value), nil
}

func (s *probeStore) Store(key, value []byte) error {
	s.log = append(s.log, fmt.Sprintf("store %s %d", probeKey(key), len(value)))
	s.pending[string(key)] = bytes.Clone(value)
	return nil
}

func (s *probeStore) Commit() error {
	s.log = append(s.log, "commit")
	s.commits++
	if s.failBefore {
		s.failBefore = false
		return errProbeCommit
	}
	s.rows, s.pending = s.pending, nil
	if s.failAfter {
		s.failAfter = false
		return errProbeCommit
	}
	return nil
}

func (s *probeStore) Rollback() error {
	s.log = append(s.log, "rollback")
	s.pending = nil
	return nil
}

func (s *probeStore) take() []string {
	log := s.log
	s.log = nil
	return log
}

// probeKey shortens a binary key to its length and last bytes for logs.
func probeKey(key []byte) string {
	tail := key
	if len(tail) > 4 {
		tail = tail[len(tail)-4:]
	}
	return fmt.Sprintf("[%d..%x]", len(key), tail)
}

func mustAtoi(t *testing.T, value string) int {
	t.Helper()
	var n int
	if _, err := fmt.Sscan(value, &n); err != nil {
		t.Fatal(err)
	}
	return n
}

func probeServer(t *testing.T) (*beaconcrypt.RowServer, *probeStore, [32]byte) {
	t.Helper()
	store := newProbeStore()
	var lineage [32]byte
	lineage[0] = 7
	server, err := beaconcrypt.NewRowServer(19, nil, nil, store, lineage)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	return server, store, lineage
}

func probeBeacon(t *testing.T, server *beaconcrypt.RowServer) (*beaconcrypt.Beacon, []byte) {
	t.Helper()
	pk, err := server.IdentityPK()
	if err != nil {
		t.Fatal(err)
	}
	mldsa, err := server.MLDSAPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	beacon, err := beaconcrypt.NewBeacon(19, pk, mldsa)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(beacon.Close)
	registration, err := beacon.GenerateRegistration()
	if err != nil {
		t.Fatal(err)
	}
	return beacon, registration
}

func probeRegister(t *testing.T, server *beaconcrypt.RowServer) (*beaconcrypt.Beacon, uint64) {
	t.Helper()
	beacon, registration := probeBeacon(t, server)
	response, err := server.RegisterBeacon(registration, []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := beacon.ProcessInitialMessage(response.Serialized); err != nil {
		t.Fatal(err)
	}
	return beacon, response.KeyID
}

// A native step runs inside Transaction. When its commit fails, before or after
// the store applies it, the library releases no output. When the commit did not
// apply, nothing is durable: the same ciphertext opens afterwards, and the next
// seal uses the same sequence the failed one would have used.
func TestLibraryFailedCommitLeavesNothingDurable(t *testing.T) {
	server, store, _ := probeServer(t)
	beacon, kid := probeRegister(t, server)
	frame, err := beacon.EncryptToServer([]byte("inbound"))
	if err != nil {
		t.Fatal(err)
	}
	open := func(session *beaconcrypt.RowSession) ([]byte, error) {
		transition, err := session.DecryptBeaconMessage(frame)
		if err != nil {
			return nil, err
		}
		if transition.Message == nil {
			return nil, errors.New("rejected")
		}
		return transition.Message.Data, nil
	}
	before := maps.Clone(store.rows)
	store.failBefore = true
	if output, err := server.Transaction(open); output != nil || !errors.Is(err, errProbeCommit) {
		t.Fatalf("failed open commit released output: %q %v", output, err)
	}
	if !maps.EqualFunc(before, store.rows, bytes.Equal) {
		t.Fatal("failed open commit changed durable rows")
	}
	if output, err := server.Transaction(open); err != nil || string(output) != "inbound" {
		t.Fatalf("open after failed commit: %q %v", output, err)
	}

	seal := func(session *beaconcrypt.RowSession) ([]byte, error) {
		transition, err := session.EncryptToBeacon(kid, []byte("outbound"))
		if err != nil {
			return nil, err
		}
		if transition.Message == nil {
			return nil, errors.New("rejected")
		}
		return fmt.Appendf(transition.Message.Data, "|seq=%d", transition.Message.Seq), nil
	}
	sealed := func() (ciphertext []byte, seq string) {
		output, err := server.Transaction(seal)
		if err != nil {
			t.Fatal(err)
		}
		at := bytes.LastIndex(output, []byte("|seq="))
		if plaintext, err := beacon.DecryptServerMessage(output[:at]); err != nil || string(plaintext) != "outbound" {
			t.Fatalf("beacon decrypt: %q %v", plaintext, err)
		}
		return output[:at], string(output[at+len("|seq="):])
	}
	_, first := sealed()
	before = maps.Clone(store.rows)
	store.failBefore = true
	if output, err := server.Transaction(seal); output != nil || !errors.Is(err, errProbeCommit) {
		t.Fatalf("failed seal commit released output: %q %v", output, err)
	}
	if !maps.EqualFunc(before, store.rows, bytes.Equal) {
		t.Fatal("failed seal commit changed durable rows")
	}
	if _, next := sealed(); next != fmt.Sprint(mustAtoi(t, first)+1) {
		t.Fatalf("seal after failed commit used sequence %s; the one before it used %s", next, first)
	}

	// A callback that fails after its native step rolls back the same way.
	before = maps.Clone(store.rows)
	if _, err := server.Transaction(func(session *beaconcrypt.RowSession) ([]byte, error) {
		if _, err := seal(session); err != nil {
			return nil, err
		}
		return nil, errors.New("application failure after native step")
	}); err == nil {
		t.Fatal("callback failure was ignored")
	}
	if !maps.EqualFunc(before, store.rows, bytes.Equal) {
		t.Fatal("failed callback changed durable rows")
	}

	// A commit that applies but reports failure (a lost acknowledgement) also
	// releases nothing, but its effects are durable: the frame is consumed.
	next, err := beacon.EncryptToServer([]byte("acknowledgement lost"))
	if err != nil {
		t.Fatal(err)
	}
	frame = next
	store.failAfter = true
	if output, err := server.Transaction(open); output != nil || !errors.Is(err, errProbeCommit) {
		t.Fatalf("lost acknowledgement released output: %q %v", output, err)
	}
	if output, err := server.Transaction(open); output != nil || err != nil {
		// The replay is an ordinary rejection inside the callback.
		if err == nil || !strings.Contains(err.Error(), "rejected") {
			t.Fatalf("consumed frame opened again: %q %v", output, err)
		}
	}
}

// A registration interrupted between its two commits leaves its replay marker.
// A retry of the same registration is then refused by AcceptRegistration
// (accepted=false, no error) inside the acceptance transaction, which writes
// nothing. The peer was never created.
func TestLibraryInterruptedRegistrationRetry(t *testing.T) {
	for _, interruption := range []string{"completion commit fails", "completion callback fails", "completion commit acknowledgement lost"} {
		t.Run(interruption, func(t *testing.T) {
			server, store, _ := probeServer(t)
			_, registration := probeBeacon(t, server)
			accepted := 0
			accept := func(session *beaconcrypt.RowSession) (beaconcrypt.RowRegistrationDecision, error) {
				ok, err := session.AcceptRegistration(registration)
				if err != nil {
					return beaconcrypt.RowRegistrationDecision{}, err
				}
				if !ok {
					return beaconcrypt.RowRegistrationDecision{Data: []byte("refused")}, nil
				}
				accepted++
				return beaconcrypt.RowRegistrationDecision{Continue: true}, nil
			}
			complete := func(session *beaconcrypt.RowSession, _ []byte) ([]byte, error) {
				transition, err := session.CompleteRegistration([]byte("hello"))
				if err != nil {
					return nil, err
				}
				if interruption == "completion callback fails" {
					return nil, errors.New("crash before completion commit")
				}
				store.failBefore = interruption == "completion commit fails"
				store.failAfter = interruption == "completion commit acknowledgement lost"
				return transition.Message.Data, nil
			}
			rowsBefore := len(store.rows)
			_, err := server.RegistrationTransaction(accept, complete)
			var phase *beaconcrypt.RowRegistrationError
			if !errors.As(err, &phase) || phase.Phase != beaconcrypt.RowCompletion {
				t.Fatalf("interrupted registration: %v", err)
			}
			afterFirst := len(store.rows)
			store.take()
			output, err := server.RegistrationTransaction(accept, complete)
			if err != nil || string(output) != "refused" || accepted != 1 {
				t.Fatalf("retry: output=%q err=%v accepted=%d", output, err, accepted)
			}
			log := store.take()
			for _, entry := range log {
				if strings.HasPrefix(entry, "store") {
					t.Fatalf("refused retry wrote a row: %v", log)
				}
			}
			t.Logf("rows: %d before, %d after the interrupted attempt; retry log %v", rowsBefore, afterFirst, log)
			if _, err := server.RegisterBeacon(registration, []byte("hello")); !errors.Is(err, beaconcrypt.ErrCrypto) {
				t.Fatalf("convenience retry: %v", err)
			}
		})
	}
}

// The provider's store adapter depends on which rows each operation touches.
func TestLibraryRowAccessPattern(t *testing.T) {
	store := newProbeStore()
	var lineage [32]byte
	lineage[0] = 9
	if _, err := beaconcrypt.OpenRowServer(store, lineage); err == nil {
		t.Fatal("opened a lineage without an identity")
	}
	openMissing := store.take()
	t.Logf("open missing: %v", openMissing)
	server, err := beaconcrypt.NewRowServer(19, nil, nil, store, lineage)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	create := store.take()
	t.Logf("create: %v", create)
	reopened, err := beaconcrypt.OpenRowServer(store, lineage)
	if err != nil {
		t.Fatal(err)
	}
	reopened.Close()
	open := store.take()
	t.Logf("open: %v", open)
	// Opening reads only the identity row, also when it is absent; creating
	// reads the identity and allocator rows as absent and writes both.
	identity := strings.Fields(create[1])[1]
	if len(openMissing) != 3 || openMissing[1] != "load-absent "+identity || openMissing[2] != "rollback" ||
		len(open) != 3 || !strings.HasPrefix(open[1], "load "+identity+" ") || open[2] != "commit" ||
		len(create) != 6 || !strings.HasPrefix(create[2], "load-absent ") || !strings.HasPrefix(create[3], "store "+identity+" ") {
		t.Fatalf("unexpected identity access: missing=%v create=%v open=%v", openMissing, create, open)
	}

	var kids []uint64
	var beacons []*beaconcrypt.Beacon
	for range 3 {
		beacon, kid := probeRegister(t, server)
		kids = append(kids, kid)
		beacons = append(beacons, beacon)
	}
	register := store.take()
	t.Logf("three registrations: kids=%v log=%v", kids, register)
	// Peer key IDs follow the server's own key ID in order.
	if kids[0] != 20 || kids[1] != 21 || kids[2] != 22 {
		t.Fatalf("peer key IDs are not sequential after server key ID 19: %v", kids)
	}

	frame, err := beacons[1].EncryptToServer([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.DecryptBeaconMessage(frame); err != nil {
		t.Fatal(err)
	}
	decrypt := store.take()
	if _, err := server.DecryptBeaconMessage(frame); !errors.Is(err, beaconcrypt.ErrCrypto) {
		t.Fatalf("replay: %v", err)
	}
	replay := store.take()
	if _, err := server.EncryptToBeacon(kids[1], []byte("y")); err != nil {
		t.Fatal(err)
	}
	encrypt := store.take()
	t.Logf("decrypt: %v", decrypt)
	t.Logf("rejected replay: %v", replay)
	t.Logf("encrypt: %v", encrypt)
	for name, log := range map[string][]string{"decrypt": decrypt, "encrypt": encrypt} {
		loads, stores := 0, 0
		for _, entry := range log {
			if strings.HasPrefix(entry, "load") {
				loads++
			}
			if strings.HasPrefix(entry, "store") {
				stores++
			}
		}
		if loads != 1 || stores != 1 {
			t.Fatalf("%s touched more than the peer row: %v", name, log)
		}
	}
}

// Creating a lineage whose identity row exists fails without writing, so a
// worker that loses a creation race cannot replace a live identity.
func TestLibraryCreateNeverOverwritesAnIdentity(t *testing.T) {
	server, store, lineage := probeServer(t)
	before := maps.Clone(store.rows)
	store.take()
	if _, err := beaconcrypt.NewRowServer(19, nil, nil, store, lineage); err == nil {
		t.Fatal("created a lineage over an existing identity")
	}
	log := store.take()
	for _, entry := range log {
		if strings.HasPrefix(entry, "store") || entry == "commit" {
			t.Fatalf("second creation wrote or committed: %v", log)
		}
	}
	if !maps.EqualFunc(before, store.rows, bytes.Equal) {
		t.Fatal("second creation changed rows")
	}
	t.Logf("second creation: %v", log)
	if _, err := server.IdentityPK(); err != nil {
		t.Fatal(err)
	}
}
