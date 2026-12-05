package engine

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
)

// The fake row server stands in for the Beaconcrypt library without cgo. It
// reads and writes rows the way the library does: creating a lineage reads the
// identity and allocator rows as absent and writes both; opening reads the
// identity row; a message reads and writes its peer's row; acceptance reads and
// writes a replay marker; completion reads the allocator and the new peer's
// absent row and writes both. Its "cryptography" is a checksummed frame with a
// sequence number, enough to detect replays and corruption.

const (
	fakeIdentityRow byte = iota
	fakeAllocatorRow
	fakePeerRow
	fakeMarkerRow
)

func fakeKey(lineage [32]byte, kind byte, id []byte) []byte {
	key := append([]byte("fake-row"), lineage[:]...)
	return append(append(key, kind), id...)
}

func fakePeerKey(lineage [32]byte, keyID uint64) []byte {
	return fakeKey(lineage, fakePeerRow, binary.BigEndian.AppendUint64(nil, keyID))
}

type fakeIdentity struct {
	KeyID uint64 `json:"key_id"`
	PK    []byte `json:"pk"`
	MLDSA []byte `json:"mldsa"`
}

type fakePeer struct {
	Sent     uint64 `json:"sent"`
	Received uint64 `json:"received"`
}

type fakeFactory struct {
	mu      sync.Mutex
	created int
	// live counts the servers created or opened and not yet closed.
	live int
	// nativeError fails the next native step after it has read its row.
	nativeError error
}

func (f *fakeFactory) failNext(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nativeError = err
}

func (f *fakeFactory) takeFailure() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	err := f.nativeError
	f.nativeError = nil
	return err
}

type fakeServer struct {
	mu       sync.Mutex
	factory  *fakeFactory
	store    RowStore
	lineage  [32]byte
	identity fakeIdentity
	closed   bool
}

func (f *fakeFactory) Create(serverKID uint64, store RowStore, lineage [32]byte) (Server, error) {
	identity := fakeIdentity{KeyID: serverKID, PK: make([]byte, 32), MLDSA: make([]byte, 32)}
	_, _ = rand.Read(identity.PK)
	_, _ = rand.Read(identity.MLDSA)
	err := fakeTransaction(store, func() error {
		for _, kind := range []byte{fakeIdentityRow, fakeAllocatorRow} {
			if value, err := store.Load(fakeKey(lineage, kind, nil)); err != nil || value != nil {
				return errors.Join(err, errors.New("fake lineage already exists"))
			}
		}
		encoded, _ := json.Marshal(identity)
		if err := store.Store(fakeKey(lineage, fakeIdentityRow, nil), encoded); err != nil {
			return err
		}
		return store.Store(fakeKey(lineage, fakeAllocatorRow, nil), binary.BigEndian.AppendUint64(nil, serverKID))
	})
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.created++
	f.live++
	f.mu.Unlock()
	return &fakeServer{factory: f, store: store, lineage: lineage, identity: identity}, nil
}

func (f *fakeFactory) Open(store RowStore, lineage [32]byte) (Server, error) {
	var identity fakeIdentity
	err := fakeTransaction(store, func() error {
		value, err := store.Load(fakeKey(lineage, fakeIdentityRow, nil))
		if err != nil {
			return err
		}
		if value == nil {
			return ErrMissingIdentity
		}
		return json.Unmarshal(value, &identity)
	})
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.live++
	f.mu.Unlock()
	return &fakeServer{factory: f, store: store, lineage: lineage, identity: identity}, nil
}

func (f *fakeFactory) liveServers() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.live
}

// fakeTransaction runs body between Begin and Commit, rolling back on error.
func fakeTransaction(store RowStore, body func() error) error {
	if err := store.Begin(); err != nil {
		_ = store.Rollback()
		return err
	}
	if err := body(); err != nil {
		_ = store.Rollback()
		return err
	}
	if err := store.Commit(); err != nil {
		_ = store.Rollback()
		return err
	}
	return nil
}

func (f *fakeFactory) SenderKeyID(ciphertext []byte) (uint64, error) {
	// Like the real precheck, this reads routing structure without
	// authenticating the frame.
	if len(ciphertext) < 26 || string(ciphertext[:2]) != "FC" {
		return 0, errors.New("malformed fake frame")
	}
	return binary.BigEndian.Uint64(ciphertext[2:10]), nil
}

func (s *fakeServer) IdentityPK() ([]byte, error)     { return bytes.Clone(s.identity.PK), nil }
func (s *fakeServer) MLDSAPublicKey() ([]byte, error) { return bytes.Clone(s.identity.MLDSA), nil }
func (s *fakeServer) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.factory.mu.Lock()
		s.factory.live--
		s.factory.mu.Unlock()
	}
	s.closed = true
}

func (s *fakeServer) Transaction(operation func(Session) ([]byte, error)) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errors.New("fake server is closed")
	}
	var output []byte
	err := fakeTransaction(s.store, func() error {
		session := &fakeSession{server: s}
		defer session.expire()
		var err error
		output, err = operation(session)
		return err
	})
	if err != nil {
		return nil, err
	}
	return output, nil
}

type fakeRegistrationError struct {
	completion bool
	cause      error
}

func (e *fakeRegistrationError) Error() string {
	return fmt.Sprintf("fake registration (completion=%t): %v", e.completion, e.cause)
}
func (e *fakeRegistrationError) Unwrap() error { return e.cause }

func (s *fakeServer) RegistrationTransaction(accept func(Session) (Decision, error), complete func(Session, []byte) ([]byte, error)) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var decision Decision
	err := fakeTransaction(s.store, func() error {
		session := &fakeSession{server: s}
		defer session.expire()
		var err error
		decision, err = accept(session)
		return err
	})
	if err != nil {
		return nil, &fakeRegistrationError{cause: err}
	}
	if !decision.Continue {
		return decision.Data, nil
	}
	var output []byte
	err = fakeTransaction(s.store, func() error {
		session := &fakeSession{server: s}
		defer session.expire()
		var err error
		output, err = complete(session, decision.Data)
		return err
	})
	if err != nil {
		return nil, &fakeRegistrationError{completion: true, cause: err}
	}
	return output, nil
}

type fakeSession struct {
	server  *fakeServer
	used    bool
	expired bool
}

func (s *fakeSession) expire() { s.expired = true }

func (s *fakeSession) begin() error {
	if s.expired || s.used {
		return errors.New("fake session allows one native step")
	}
	s.used = true
	return nil
}

type fakeFrame struct {
	keyID, seq uint64
	payload    []byte
}

// Frames are kind(2) | key ID(8) | sequence(8) | checksum(8) | payload.
func fakeFrameBytes(kind string, keyID, seq uint64, payload []byte) []byte {
	frame := binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64([]byte(kind), keyID), seq)
	sum := sha256.Sum256(append(bytes.Clone(frame), payload...))
	return append(append(frame, sum[:8]...), payload...)
}

func parseFakeFrame(frame []byte, kind string) (fakeFrame, bool) {
	if len(frame) < 26 || string(frame[:2]) != kind {
		return fakeFrame{}, false
	}
	parsed := fakeFrame{keyID: binary.BigEndian.Uint64(frame[2:10]), seq: binary.BigEndian.Uint64(frame[10:18]), payload: frame[26:]}
	return parsed, bytes.Equal(fakeFrameBytes(kind, parsed.keyID, parsed.seq, parsed.payload), frame)
}

func (s *fakeSession) peer(keyID uint64) ([]byte, *fakePeer, error) {
	key := fakePeerKey(s.server.lineage, keyID)
	value, err := s.server.store.Load(key)
	if err != nil || value == nil {
		return key, nil, err
	}
	var peer fakePeer
	if err := json.Unmarshal(value, &peer); err != nil {
		return key, nil, err
	}
	return key, &peer, nil
}

func (s *fakeSession) Decrypt(ciphertext []byte) (Transition, error) {
	if err := s.begin(); err != nil {
		return Transition{}, err
	}
	// Like the library, a frame's claimed peer row is read even when the frame
	// then fails authentication.
	frame, ok := parseFakeFrame(ciphertext, "FC")
	var keyID uint64
	if len(ciphertext) >= 10 {
		keyID = binary.BigEndian.Uint64(ciphertext[2:10])
	}
	key, peer, err := s.peer(keyID)
	if err != nil {
		return Transition{}, err
	}
	if err := s.server.factory.takeFailure(); err != nil {
		return Transition{}, err
	}
	if !ok || peer == nil || frame.seq <= peer.Received {
		return Transition{}, nil
	}
	peer.Received = frame.seq
	encoded, _ := json.Marshal(peer)
	if err := s.server.store.Store(key, encoded); err != nil {
		return Transition{}, err
	}
	return Transition{HasMessage: true, Data: bytes.Clone(frame.payload), KeyID: frame.keyID, Seq: frame.seq, Changed: true}, nil
}

func (s *fakeSession) Encrypt(keyID uint64, plaintext []byte) (Transition, error) {
	if err := s.begin(); err != nil {
		return Transition{}, err
	}
	key, peer, err := s.peer(keyID)
	if err != nil {
		return Transition{}, err
	}
	if err := s.server.factory.takeFailure(); err != nil {
		return Transition{}, err
	}
	if peer == nil || len(plaintext) == 0 {
		return Transition{}, nil
	}
	peer.Sent++
	encoded, _ := json.Marshal(peer)
	if err := s.server.store.Store(key, encoded); err != nil {
		return Transition{}, err
	}
	return Transition{HasMessage: true, Data: fakeFrameBytes("FS", keyID, peer.Sent, plaintext), KeyID: keyID, Seq: peer.Sent, Changed: true}, nil
}

func (s *fakeSession) AcceptRegistration(registration []byte) (bool, error) {
	if err := s.begin(); err != nil {
		return false, err
	}
	if !bytes.HasPrefix(registration, []byte("FR")) || len(registration) != 18 {
		return false, fmt.Errorf("%w: not a fake registration", ErrInvalidRegistration)
	}
	sum := sha256.Sum256(registration)
	key := fakeKey(s.server.lineage, fakeMarkerRow, sum[:])
	value, err := s.server.store.Load(key)
	if err != nil {
		return false, err
	}
	if value != nil {
		return false, nil
	}
	return true, s.server.store.Store(key, []byte{1})
}

func (s *fakeSession) CompleteRegistration(initial []byte) (Transition, error) {
	if s.expired || s.used {
		return Transition{}, errors.New("fake session allows one native step")
	}
	s.used = true
	allocatorKey := fakeKey(s.server.lineage, fakeAllocatorRow, nil)
	allocator, err := s.server.store.Load(allocatorKey)
	if err != nil || len(allocator) != 8 {
		return Transition{}, errors.Join(err, errors.New("fake allocator is missing"))
	}
	keyID := binary.BigEndian.Uint64(allocator) + 1
	key, peer, err := s.peer(keyID)
	if err != nil || peer != nil {
		return Transition{}, errors.Join(err, errors.New("fake peer row already exists"))
	}
	if err := s.server.factory.takeFailure(); err != nil {
		return Transition{}, err
	}
	if err := s.server.store.Store(allocatorKey, binary.BigEndian.AppendUint64(nil, keyID)); err != nil {
		return Transition{}, err
	}
	encoded, _ := json.Marshal(fakePeer{Sent: 1})
	if err := s.server.store.Store(key, encoded); err != nil {
		return Transition{}, err
	}
	return Transition{HasMessage: true, Data: fakeFrameBytes("FI", keyID, 1, initial), KeyID: keyID, Seq: 1, Changed: true}, nil
}

// fakeBeacon is the agent side of the fake protocol.
type fakeBeacon struct {
	registration []byte
	keyID        uint64
	sent         uint64
}

func newFakeBeacon() *fakeBeacon {
	registration := make([]byte, 18)
	copy(registration, "FR")
	_, _ = rand.Read(registration[2:])
	return &fakeBeacon{registration: registration}
}

func (b *fakeBeacon) frame(payload []byte) []byte {
	b.sent++
	return fakeFrameBytes("FC", b.keyID, b.sent, payload)
}
