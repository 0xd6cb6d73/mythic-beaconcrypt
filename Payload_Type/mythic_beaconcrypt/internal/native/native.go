// Package native adapts the pinned Beaconcrypt Go binding's row server to the
// engine without changing its protocol. The engine supplies the row store.
package native

import (
	"errors"
	"fmt"

	beaconcrypt "github.com/0xd6cb6d73/beaconcrypt/go"
	"github.com/0xd6cb6d73/mythic-beaconcrypt/internal/engine"
)

const (
	UpstreamCommit  = "f5ef4099a0201c5086b07006aaa34bbeeac8c27f"
	UpstreamVersion = "0.7.6"
)

type Factory struct{}

var _ engine.Factory = Factory{}
var _ engine.Server = (*server)(nil)
var _ engine.Session = session{}

// Create makes a new lineage with fresh identity seeds from the operating
// system and commits its identity and allocator rows.
func (Factory) Create(serverKID uint64, store engine.RowStore, lineage [32]byte) (engine.Server, error) {
	handle, err := beaconcrypt.NewRowServer(serverKID, nil, nil, store, lineage)
	if err != nil {
		return nil, err
	}
	return &server{handle: handle}, nil
}

// Open reads only the lineage's identity row.
func (Factory) Open(store engine.RowStore, lineage [32]byte) (engine.Server, error) {
	handle, err := beaconcrypt.OpenRowServer(store, lineage)
	var persistence *beaconcrypt.PersistenceError
	if errors.As(err, &persistence) && persistence.Code == beaconcrypt.StatusMissingSnapshot {
		return nil, fmt.Errorf("%w: %w", engine.ErrMissingIdentity, err)
	}
	if err != nil {
		return nil, err
	}
	return &server{handle: handle}, nil
}

func (Factory) SenderKeyID(ciphertext []byte) (uint64, error) {
	return senderKeyID(ciphertext)
}

type server struct {
	handle *beaconcrypt.RowServer
}

func (s *server) IdentityPK() ([]byte, error) { return s.handle.IdentityPK() }

func (s *server) MLDSAPublicKey() ([]byte, error) { return s.handle.MLDSAPublicKey() }

func (s *server) Transaction(operation func(engine.Session) ([]byte, error)) ([]byte, error) {
	return s.handle.Transaction(func(rows *beaconcrypt.RowSession) ([]byte, error) {
		return operation(session{rows})
	})
}

func (s *server) RegistrationTransaction(accept func(engine.Session) (engine.Decision, error), complete func(engine.Session, []byte) ([]byte, error)) ([]byte, error) {
	return s.handle.RegistrationTransaction(func(rows *beaconcrypt.RowSession) (beaconcrypt.RowRegistrationDecision, error) {
		decision, err := accept(session{rows})
		return beaconcrypt.RowRegistrationDecision{Continue: decision.Continue, Data: decision.Data}, err
	}, func(rows *beaconcrypt.RowSession, context []byte) ([]byte, error) {
		return complete(session{rows}, context)
	})
}

func (s *server) Close() { s.handle.Close() }

type session struct {
	rows *beaconcrypt.RowSession
}

func transition(value *beaconcrypt.RowTransition, err error) (engine.Transition, error) {
	if err != nil {
		return engine.Transition{}, err
	}
	result := engine.Transition{Changed: value.Changed}
	if value.Message != nil {
		result.HasMessage, result.Data, result.KeyID, result.Seq = true, value.Message.Data, value.Message.KeyID, value.Message.Seq
	}
	return result, nil
}

func (s session) Decrypt(ciphertext []byte) (engine.Transition, error) {
	return transition(s.rows.DecryptBeaconMessage(ciphertext))
}

func (s session) Encrypt(keyID uint64, plaintext []byte) (engine.Transition, error) {
	return transition(s.rows.EncryptToBeacon(keyID, plaintext))
}

// AcceptRegistration checks the registration's structure before the native
// call, so malformed input never reaches the stateful acceptance step.
func (s session) AcceptRegistration(registration []byte) (bool, error) {
	if err := validateRegistration(registration); err != nil {
		return false, fmt.Errorf("%w: %w", engine.ErrInvalidRegistration, err)
	}
	return s.rows.AcceptRegistration(registration)
}

func (s session) CompleteRegistration(initial []byte) (engine.Transition, error) {
	return transition(s.rows.CompleteRegistration(initial))
}
