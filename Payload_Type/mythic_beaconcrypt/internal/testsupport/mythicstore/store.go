// Package mythicstore is an in-memory model of Mythic's crypto-provider
// storage RPC for tests. It follows the commit rules of Mythic's store: a saved
// result for the same request wins, then every expectation must hold, then the
// writes and result apply together. It counts calls and bytes, and can drop a
// commit acknowledgement or fail a commit before applying it.
package mythicstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"sync"
	"time"

	"github.com/0xd6cb6d73/mythic-beaconcrypt/internal/wirecheck"
	wire "github.com/MythicMeta/MythicContainer/cryptoproviderstructs"
)

// ErrLostAcknowledgement is returned for a commit that was applied but whose
// reply is treated as lost.
var ErrLostAcknowledgement = errors.New("mythicstore: commit acknowledgement lost")

// Stats counts storage calls. StateBytesRead and StateBytesWritten count
// state_blob bytes returned by load and applied by commit; WireBytes counts the
// JSON input and result bytes of every call.
type Stats struct {
	Loads, Commits, Lookups           int
	StateBytesRead, StateBytesWritten int
	WireBytes                         int
}

type resultKey struct {
	wire.StateKey
	requestID string
}

type Store struct {
	mu      sync.Mutex
	rows    map[wire.StateKey]wire.StoredState
	results map[resultKey]wire.OperationResult
	stats   Stats
	loseAck int
	fail    []error
	// BeforeCommit, if set, runs before each commit is examined, outside the
	// store's lock, so a test can change rows concurrently.
	BeforeCommit func(wire.CommitRequest)
	// CheckContext, if set, must accept every call's context.
	CheckContext func(context.Context) error
}

func New() *Store {
	return &Store{rows: map[wire.StateKey]wire.StoredState{}, results: map[resultKey]wire.OperationResult{}}
}

// LoseNextCommitAcknowledgement applies the next commit and then reports
// ErrLostAcknowledgement instead of its result.
func (s *Store) LoseNextCommitAcknowledgement() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loseAck++
}

// FailNextCommit fails the next commit with err without applying it.
func (s *Store) FailNextCommit(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fail = append(s.fail, err)
}

// DeleteResults removes every saved result, as Mythic's retention pruning does.
func (s *Store) DeleteResults() {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.results)
}

func (s *Store) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

func (s *Store) ResetStats() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stats = Stats{}
}

// Rows returns a copy of every row in namespace, keyed by state ID.
func (s *Store) Rows(namespace string) map[string]wire.StoredState {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows := map[string]wire.StoredState{}
	for key, row := range s.rows {
		if key.Namespace == namespace {
			row.StateBlob = bytes.Clone(row.StateBlob)
			rows[key.StateID] = row
		}
	}
	return rows
}

// ResultCount returns the number of saved results.
func (s *Store) ResultCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.results)
}

func (s *Store) check(ctx context.Context) error {
	if s.CheckContext != nil {
		return s.CheckContext(ctx)
	}
	return nil
}

func wireSize(values ...any) int {
	total := 0
	for _, value := range values {
		encoded, _ := json.Marshal(value)
		total += len(encoded)
	}
	return total
}

func (s *Store) Load(ctx context.Context, key wire.StateKey) (wire.StoredState, error) {
	if err := s.check(ctx); err != nil {
		return wire.StoredState{}, err
	}
	if err := wirecheck.StateKey(key); err != nil {
		return wire.StoredState{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stats.Loads++
	row, ok := s.rows[key]
	if !ok {
		s.stats.WireBytes += wireSize(key)
		return wire.StoredState{}, wirecheck.ErrNotFound
	}
	row.StateBlob = bytes.Clone(row.StateBlob)
	s.stats.StateBytesRead += len(row.StateBlob)
	s.stats.WireBytes += wireSize(key, row)
	return row, nil
}

func (s *Store) Commit(ctx context.Context, req wire.CommitRequest) (wire.CommitResult, error) {
	if err := s.check(ctx); err != nil {
		return wire.CommitResult{}, err
	}
	if err := wirecheck.Commit(req); err != nil {
		return wire.CommitResult{}, err
	}
	if s.BeforeCommit != nil {
		s.BeforeCommit(req)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stats.Commits++
	s.stats.WireBytes += wireSize(req)
	if len(s.fail) > 0 {
		err := s.fail[0]
		s.fail = s.fail[1:]
		return wire.CommitResult{}, err
	}
	if req.Result != nil {
		key := resultKey{wire.StateKey{Namespace: req.Namespace, StateID: req.Result.StateID}, req.Result.RequestID}
		if saved, ok := s.results[key]; ok {
			if saved.InputDigest != req.Result.InputDigest {
				return wire.CommitResult{}, wirecheck.ErrRequestConflict
			}
			return wire.CommitResult{Revisions: []wire.RowRevision{}, Result: saved.Result, Cached: true}, nil
		}
	}
	for _, e := range req.Expect {
		row, present := s.rows[wire.StateKey{Namespace: req.Namespace, StateID: e.StateID}]
		if e.Absent == present || present && row.Revision != e.Revision {
			return wire.CommitResult{}, &wirecheck.PreconditionError{StateID: e.StateID}
		}
	}
	rows := maps.Clone(s.rows)
	result := wire.CommitResult{Revisions: []wire.RowRevision{}}
	written := 0
	for _, w := range req.Writes {
		key := wire.StateKey{Namespace: req.Namespace, StateID: w.StateID}
		providerJSON, _ := wirecheck.NormalizeProviderJSON(w.StateBlob, w.ProviderJSON)
		row := rows[key]
		row.StateKey, row.StateBlob, row.ProviderJSON = key, bytes.Clone(w.StateBlob), providerJSON
		row.Revision++
		row.UpdatedAt = time.Now()
		rows[key] = row
		written += len(w.StateBlob)
		result.Revisions = append(result.Revisions, wire.RowRevision{StateID: w.StateID, Revision: row.Revision})
	}
	if req.Result != nil {
		key := wire.StateKey{Namespace: req.Namespace, StateID: req.Result.StateID}
		row, ok := rows[key]
		if !ok {
			return wire.CommitResult{}, &wirecheck.PreconditionError{StateID: req.Result.StateID}
		}
		s.results[resultKey{key, req.Result.RequestID}] = wire.OperationResult{StateKey: key, RequestID: req.Result.RequestID,
			InputDigest: req.Result.InputDigest, Result: bytes.Clone(req.Result.Result), Revision: row.Revision, CreatedAt: time.Now()}
		result.Result = bytes.Clone(req.Result.Result)
	}
	s.rows = rows
	s.stats.StateBytesWritten += written
	if s.loseAck > 0 {
		s.loseAck--
		return wire.CommitResult{}, ErrLostAcknowledgement
	}
	s.stats.WireBytes += wireSize(result)
	return result, nil
}

func (s *Store) LookupResult(ctx context.Context, req wire.LookupResultRequest) (wire.OperationResult, error) {
	if err := s.check(ctx); err != nil {
		return wire.OperationResult{}, err
	}
	if err := wirecheck.LookupResult(req); err != nil {
		return wire.OperationResult{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stats.Lookups++
	s.stats.WireBytes += wireSize(req)
	saved, ok := s.results[resultKey{req.StateKey, req.RequestID}]
	if !ok {
		return wire.OperationResult{}, wirecheck.ErrNotFound
	}
	if saved.InputDigest != req.InputDigest {
		return wire.OperationResult{}, wirecheck.ErrRequestConflict
	}
	s.stats.WireBytes += wireSize(saved)
	saved.Result = bytes.Clone(saved.Result)
	return saved, nil
}

// Handle answers one storage RPC body as Mythic's route does, for tests that
// exercise the provider's storage client over a broker.
func (s *Store) Handle(ctx context.Context, providerName string, body []byte) ([]byte, error) {
	var request struct {
		APIVersion   int             `json:"api_version"`
		RequestID    string          `json:"request_id"`
		ProviderName string          `json:"provider_name"`
		Method       string          `json:"method"`
		Input        json.RawMessage `json:"input"`
	}
	if err := json.Unmarshal(body, &request); err != nil {
		return nil, err
	}
	if request.APIVersion != wire.APIVersion || request.ProviderName != providerName {
		return nil, errors.New("mythicstore: storage request for another provider or version")
	}
	decode := func(target any) error {
		decoder := json.NewDecoder(bytes.NewReader(request.Input))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(target); err != nil {
			return wirecheck.ErrInvalidInput
		}
		return nil
	}
	var result any
	var err error
	switch request.Method {
	case "load":
		var input wire.StateKey
		if err = decode(&input); err == nil {
			result, err = s.Load(ctx, input)
		}
	case "commit":
		var input wire.CommitRequest
		if err = decode(&input); err == nil {
			result, err = s.Commit(ctx, input)
		}
	case "get_result":
		var input wire.LookupResultRequest
		if err = decode(&input); err == nil {
			result, err = s.LookupResult(ctx, input)
		}
	default:
		err = wirecheck.ErrInvalidInput
	}
	if errors.Is(err, ErrLostAcknowledgement) {
		return nil, err
	}
	response := map[string]any{"api_version": wire.APIVersion, "request_id": request.RequestID, "provider_name": request.ProviderName, "success": err == nil}
	if err != nil {
		response["error"] = storageFailure(err)
	} else {
		response["result"] = result
	}
	return json.Marshal(response)
}

// storageFailure maps a storage error to its wire code as Mythic's route does.
func storageFailure(err error) *wire.StorageFailure {
	failure := &wire.StorageFailure{Code: wire.StorageInternalError, Message: "crypto provider storage unavailable"}
	for _, entry := range []struct {
		cause error
		code  string
	}{
		{wirecheck.ErrInvalidInput, wire.StorageInvalidInput}, {wirecheck.ErrNotFound, wire.StorageNotFound},
		{wirecheck.ErrPreconditionFailed, wire.StoragePreconditionFailed}, {wirecheck.ErrRequestConflict, wire.StorageRequestConflict},
	} {
		if errors.Is(err, entry.cause) {
			failure.Code, failure.Message = entry.code, entry.cause.Error()
			break
		}
	}
	var precondition *wirecheck.PreconditionError
	if errors.As(err, &precondition) {
		failure.Message, failure.StateID = precondition.Error(), precondition.StateID
	}
	return failure
}
