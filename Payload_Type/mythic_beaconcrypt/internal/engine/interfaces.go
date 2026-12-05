// Package engine composes Beaconcrypt row servers with Mythic's storage API.
// It has no cgo or transport dependency so durability can be tested
// independently of the native library.
package engine

import (
	"context"
	"errors"

	wire "github.com/MythicMeta/MythicContainer/cryptoproviderstructs"
)

// ErrMissingIdentity reports that a lineage has no server identity row yet.
// Factory.Open returns it only when it read the identity row as absent.
var ErrMissingIdentity = errors.New("server identity is absent")

// ErrInvalidRegistration reports a registration refused before the stateful
// acceptance step, which therefore consumed nothing.
var ErrInvalidRegistration = errors.New("invalid registration")

// RowStore is the library's row-storage callback interface: Load returns nil
// for an absent key, Store buffers, Commit durably applies, Rollback discards.
type RowStore interface {
	Begin() error
	Load(key []byte) ([]byte, error)
	Store(key, value []byte) error
	Commit() error
	Rollback() error
}

// Transition is the pending outcome of one native step inside a transaction.
// HasMessage is false for a rejection. Changed reports a native state change,
// which can happen without a message.
type Transition struct {
	HasMessage bool
	Data       []byte
	KeyID      uint64
	Seq        uint64
	Changed    bool
}

// Session exists only during a transaction callback and allows at most one
// native step. A returned error aborts the transaction.
type Session interface {
	Decrypt(ciphertext []byte) (Transition, error)
	Encrypt(keyID uint64, plaintext []byte) (Transition, error)
	AcceptRegistration(registration []byte) (bool, error)
	CompleteRegistration(initial []byte) (Transition, error)
}

// Decision ends the registration acceptance phase: Continue runs completion,
// otherwise Data is the call's result.
type Decision struct {
	Continue bool
	Data     []byte
}

// Server is a row server of one lineage. Several servers of one lineage may
// run at once, each over a store of its own on the same rows. Transaction
// commits the callback's rows and native step together and returns the
// callback's output only after that commit. RegistrationTransaction commits
// acceptance and completion separately.
type Server interface {
	IdentityPK() ([]byte, error)
	MLDSAPublicKey() ([]byte, error)
	Transaction(func(Session) ([]byte, error)) ([]byte, error)
	RegistrationTransaction(accept func(Session) (Decision, error), complete func(Session, []byte) ([]byte, error)) ([]byte, error)
	Close()
}

// Factory implementations must support concurrent calls for different stores.
type Factory interface {
	Create(serverKID uint64, store RowStore, lineage [32]byte) (Server, error)
	Open(store RowStore, lineage [32]byte) (Server, error)
	SenderKeyID(ciphertext []byte) (uint64, error)
}

// Store is Mythic's storage RPC as the provider's storage client exposes it.
type Store interface {
	Load(context.Context, wire.StateKey) (wire.StoredState, error)
	Commit(context.Context, wire.CommitRequest) (wire.CommitResult, error)
	LookupResult(context.Context, wire.LookupResultRequest) (wire.OperationResult, error)
}

type Config struct {
	// Namespace is the Mythic storage namespace of every row.
	Namespace              string
	ServerKID              uint64
	ResultRetentionSeconds int
}
