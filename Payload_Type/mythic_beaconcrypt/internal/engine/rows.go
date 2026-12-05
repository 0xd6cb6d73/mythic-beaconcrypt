package engine

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/0xd6cb6d73/mythic-beaconcrypt/internal/wirecheck"
	wire "github.com/MythicMeta/MythicContainer/cryptoproviderstructs"
)

// rowPrefix starts the state ID of every library row. The rest is the binary
// key in unpadded base64url, whose alphabet is within Mythic's state ID rules.
const rowPrefix = "bc/"

// maxRowKeyBytes is the longest library key whose state ID fits Mythic's limit.
var maxRowKeyBytes = base64.RawURLEncoding.DecodedLen(wirecheck.MaxStateIDBytes - len(rowPrefix))

func rowStateID(key []byte) (string, error) {
	if len(key) == 0 || len(key) > maxRowKeyBytes {
		return "", fmt.Errorf("library row key of %d bytes does not fit a storage state ID", len(key))
	}
	return rowPrefix + base64.RawURLEncoding.EncodeToString(key), nil
}

func validRowStateID(stateID string) bool {
	encoded, ok := strings.CutPrefix(stateID, rowPrefix)
	if !ok {
		return false
	}
	key, err := base64.RawURLEncoding.DecodeString(encoded)
	return err == nil && len(key) > 0 && len(key) <= maxRowKeyBytes && base64.RawURLEncoding.EncodeToString(key) == encoded
}

var (
	errUnbound         = errors.New("row storage used outside a provider request")
	errNoTransaction   = errors.New("row storage used outside a transaction")
	errUnreadWrite     = errors.New("library wrote a row it did not read in the same transaction")
	errResultSaved     = errors.New("a result was already saved for this request; the commit applied nothing")
	errTransactionOpen = errors.New("row transaction is already open")
	errCreateExisting  = errors.New("creating a server would change an existing row")
)

type rowRead struct {
	revision int64 // 0 for an absent row
	value    []byte
}

// commitOutcome describes the last Commit of a rowAdapter.
type commitOutcome struct {
	sent   bool            // a Mythic commit was sent
	err    error           // its error
	cached json.RawMessage // a result saved earlier, returned instead of applying
	result json.RawMessage // the stored result of an applied commit
}

// rowAdapter implements the library's RowStore over Mythic storage for one
// row server. Each library transaction becomes at most one Mythic commit:
// every row read becomes an expectation (its revision, or absent), the
// buffered writes are the commit's writes, and an attached request result is
// saved in the same commit. A transaction that writes nothing and has no
// result sends nothing. Only the request holding the adapter's server calls
// it, and that request's context is bound meanwhile, because storage is
// authorized by that request and the library callbacks take no context.
type rowAdapter struct {
	store     Store
	namespace string
	ctx       context.Context

	active     bool
	reads      map[string]rowRead
	readOrder  []string
	writes     map[string][]byte
	writeOrder []string
	result     *wire.ResultRecord
	outcome    commitOutcome
	// createOnly makes Commit refuse any transaction that read a present
	// row, so creating a server can never replace an existing identity.
	createOnly bool
}

func newRowAdapter(store Store, namespace string) *rowAdapter {
	return &rowAdapter{store: store, namespace: namespace}
}

// bind makes ctx the context of storage calls until unbind.
func (a *rowAdapter) bind(ctx context.Context) { a.ctx = ctx }

// unbind refuses storage calls until the next bind.
func (a *rowAdapter) unbind() { a.ctx = nil }

// Begin starts a transaction. The reads of the previous transaction remain
// visible through readIDs until then, including after a rollback.
func (a *rowAdapter) Begin() error {
	if a.ctx == nil {
		return errUnbound
	}
	if a.active {
		return errTransactionOpen
	}
	a.active = true
	a.reads, a.readOrder = map[string]rowRead{}, nil
	a.writes, a.writeOrder = map[string][]byte{}, nil
	a.result, a.outcome = nil, commitOutcome{}
	return nil
}

func (a *rowAdapter) Load(key []byte) ([]byte, error) {
	if !a.active {
		return nil, errNoTransaction
	}
	stateID, err := rowStateID(key)
	if err != nil {
		return nil, err
	}
	if value, ok := a.writes[stateID]; ok {
		return bytes.Clone(value), nil
	}
	if read, ok := a.reads[stateID]; ok {
		return bytes.Clone(read.value), nil
	}
	state, err := a.store.Load(a.ctx, wire.StateKey{Namespace: a.namespace, StateID: stateID})
	if errors.Is(err, wirecheck.ErrNotFound) {
		a.reads[stateID] = rowRead{}
		a.readOrder = append(a.readOrder, stateID)
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	value := state.StateBlob
	if value == nil {
		value = []byte{}
	}
	a.reads[stateID] = rowRead{revision: state.Revision, value: value}
	a.readOrder = append(a.readOrder, stateID)
	return bytes.Clone(value), nil
}

func (a *rowAdapter) Store(key, value []byte) error {
	if !a.active {
		return errNoTransaction
	}
	stateID, err := rowStateID(key)
	if err != nil {
		return err
	}
	if _, ok := a.reads[stateID]; !ok {
		return errUnreadWrite
	}
	if _, ok := a.writes[stateID]; !ok {
		a.writeOrder = append(a.writeOrder, stateID)
	}
	a.writes[stateID] = bytes.Clone(value)
	return nil
}

// attach saves record in the current transaction's commit.
func (a *rowAdapter) attach(record wire.ResultRecord) {
	a.result = &record
}

func (a *rowAdapter) Commit() error {
	if !a.active {
		return errNoTransaction
	}
	a.active = false
	if len(a.writeOrder) == 0 && a.result == nil {
		return nil
	}
	if a.createOnly {
		for _, read := range a.reads {
			if read.revision != 0 {
				return errCreateExisting
			}
		}
	}
	request := wire.CommitRequest{Namespace: a.namespace, Expect: make([]wire.Expectation, 0, len(a.readOrder)), Writes: make([]wire.StateWrite, 0, len(a.writeOrder)), Result: a.result}
	for _, stateID := range a.readOrder {
		if revision := a.reads[stateID].revision; revision == 0 {
			request.Expect = append(request.Expect, wire.Expectation{StateID: stateID, Absent: true})
		} else {
			request.Expect = append(request.Expect, wire.Expectation{StateID: stateID, Revision: revision})
		}
	}
	for _, stateID := range a.writeOrder {
		request.Writes = append(request.Writes, wire.StateWrite{StateID: stateID, StateBlob: a.writes[stateID]})
	}
	a.outcome.sent = true
	committed, err := a.store.Commit(a.ctx, request)
	if err != nil {
		a.outcome.err = err
		return err
	}
	if committed.Cached {
		// The library must not treat its writes as applied.
		a.outcome.cached = committed.Result
		return errResultSaved
	}
	a.outcome.result = committed.Result
	return nil
}

func (a *rowAdapter) Rollback() error {
	a.active = false
	a.writes, a.writeOrder, a.result = nil, nil, nil
	return nil
}

// readIDs returns the rows the current or last transaction read, in order.
func (a *rowAdapter) readIDs() []string { return append([]string(nil), a.readOrder...) }

// absentReads returns the rows the current or last transaction read as absent.
func (a *rowAdapter) absentReads() []string {
	var absent []string
	for _, stateID := range a.readOrder {
		if a.reads[stateID].revision == 0 {
			absent = append(absent, stateID)
		}
	}
	return absent
}
