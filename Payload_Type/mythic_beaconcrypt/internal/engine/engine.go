package engine

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/0xd6cb6d73/mythic-beaconcrypt/internal/wirecheck"
	wire "github.com/MythicMeta/MythicContainer/cryptoproviderstructs"
	"github.com/google/uuid"
)

const (
	// Scheme names the Beaconcrypt server protocol. Clients choose their own
	// implementation (for example native or WASM) without a provider change.
	Scheme = "beaconcrypt"
	// MaxProviderMessageBytes matches Beaconcrypt's complete encoded-frame bound.
	// It is advertised as max_message_bytes. It is fixed rather than
	// configurable: clients enforce the same library constant before encrypting
	// and cannot learn a lower deployment limit. Plaintext must also leave room
	// for the protocol's authentication and CBOR framing; the native library
	// enforces that bound before changing a ratchet.
	MaxProviderMessageBytes = 32 << 20

	profileRefPrefix = "operation:"
	sessionRefPrefix = "peer:"
	// commitAttempts bounds how often a message step starts again after its
	// commit found the session row changed by another writer.
	commitAttempts = 3
	// materialVersion identifies the build material and the wire protocol it
	// belongs to. It changes with every Beaconcrypt release whose agents cannot
	// talk to this provider, so a builder that checks it refuses a mismatched
	// pair at build time.
	materialVersion = 2
	// admissionShare is the part of a request's time budget it may spend
	// waiting for its lane. The rest is kept for the request's own
	// storage calls and native step.
	admissionShare = 2
	// maxAdmissionWait caps that wait. Mythic waits 10 seconds for each reply
	// and then sends the request again, so a refusal must reach it well inside
	// that time to be seen at all.
	maxAdmissionWait = 5 * time.Second
	// MaxWaitingRequests bounds the requests waiting for busy operations,
	// across all operations. A waiting request holds one of the transport's
	// concurrent workers, so this is half of them: backlogs can never hold
	// every worker, and a request for an operation that is not busy is served
	// at once.
	MaxWaitingRequests = 16
	// maxWaitingPerOperation bounds the requests waiting in one operation, so
	// one operation's backlogs take at most half of the places to wait.
	maxWaitingPerOperation = MaxWaitingRequests / 2
	// maxWaitingPerLane bounds the requests waiting in one lane, so a backlog
	// on one session, such as a flood of frames sent to one route, takes at
	// most half of its operation's places.
	maxWaitingPerLane = maxWaitingPerOperation / 2
	// maxIdleServers bounds the row servers an operation keeps open between
	// requests. When more requests run at once, each extra one opens a server,
	// which costs a load of the identity row, and closes it afterwards.
	maxIdleServers = 8
	// operationLane is the lane of an operation's profile and registration
	// requests.
	operationLane = "operation"
)

// errRejected aborts a transaction whose request the engine refuses; the
// refusal itself is reported separately and nothing is committed.
var errRejected = errors.New("request refused inside the transaction")

var errNotProvisioned = errors.New("operation has no server identity")

// SupportedSchemes returns independently owned capability names.
func SupportedSchemes() []string { return []string{Scheme} }

func isBeaconcryptScheme(scheme string) bool { return scheme == Scheme }

// Engine serves every Mythic operation from Beaconcrypt row servers of its
// own. An operation's rows are found again after a restart from its lineage,
// which derives from the namespace, the server key ID and the operation ID;
// there is no index record.
//
// Each request runs in a lane (see laneKey): the requests for one session
// share a lane, and an operation's profile and registration requests share
// another. Requests in one lane run one at a time and wait for each other only
// within their admission budget (see admit). Lanes run independently, each
// request on a row server that no other request uses meanwhile (see acquire),
// so a backlog on one session does not hold up the operation's other
// sessions. Storage commits still check every row a step read, so lanes order
// work but correctness never depends on them.
//
// Callers must check that a request's authorization context is the one its
// delivery carries; Mythic validates that context when a storage call presents
// it, and every successful request makes one.
type Engine struct {
	mu         sync.Mutex
	config     Config
	factory    Factory
	store      Store
	operations map[int]*operation
	closed     bool
	// waiting counts the requests waiting in any lane.
	waiting int
	// active counts the requests inside the engine, which Close waits for.
	active sync.WaitGroup
}

// operation is the entry of one operation. Engine.mu guards its counters, its
// lanes and its idle servers.
type operation struct {
	id      int
	lineage [32]byte
	// refs counts the requests inside the operation, and waiting those of
	// them waiting in one of its lanes.
	refs    int
	waiting int
	lanes   map[string]*lane
	// idle holds open servers that no request is using.
	idle []*worker
}

// lane orders the requests whose storage steps would conflict.
type lane struct {
	key string
	// gate holds one token while a request runs in the lane.
	gate chan struct{}
	// refs counts the requests running or waiting in the lane, and waiting
	// those waiting.
	refs    int
	waiting int
}

// worker is an open row server with the storage adapter it alone uses. One
// request at a time holds it, so the server's calls never overlap.
type worker struct {
	server     Server
	rows       *rowAdapter
	identityID string
	identityPK []byte
	mldsaPK    []byte
}

func New(config Config, factory Factory, store Store) (*Engine, error) {
	if factory == nil || store == nil {
		return nil, errors.New("native factory and storage are required")
	}
	if config.Namespace == "" {
		config.Namespace = "beaconcrypt"
	}
	if wirecheck.StateKey(wire.StateKey{Namespace: config.Namespace, StateID: "x"}) != nil {
		return nil, errors.New("invalid storage namespace")
	}
	if config.ResultRetentionSeconds == 0 {
		config.ResultRetentionSeconds = 86400
	}
	if config.ResultRetentionSeconds < 1 {
		return nil, errors.New("invalid result retention")
	}
	return &Engine{config: config, factory: factory, store: store, operations: map[int]*operation{}}, nil
}

func (e *Engine) Capabilities() wire.Capabilities {
	return wire.Capabilities{APIVersion: wire.APIVersion, Schemes: SupportedSchemes(), Establishment: "single_round", SessionPersistence: "durable", MaxMessageBytes: MaxProviderMessageBytes, ResultRetentionSeconds: e.config.ResultRetentionSeconds}
}

// Lineage identifies the row server of one operation.
func Lineage(namespace string, serverKID uint64, operationID int) [32]byte {
	return sha256.Sum256(fmt.Appendf(nil, "mythic-beaconcrypt row lineage v1\x00%s\x00%d\x00%d", namespace, serverKID, operationID))
}

func profileRef(operationID int) string { return profileRefPrefix + strconv.Itoa(operationID) }

func sessionRef(keyID uint64) string { return sessionRefPrefix + strconv.FormatUint(keyID, 10) }

func sessionKeyID(ref string) (uint64, bool) {
	digits, ok := strings.CutPrefix(ref, sessionRefPrefix)
	if !ok {
		return 0, false
	}
	keyID, err := strconv.ParseUint(digits, 10, 64)
	return keyID, err == nil && sessionRef(keyID) == ref
}

func reply(request wire.Request) wire.Response {
	return wire.Response{APIVersion: wire.APIVersion, RequestID: request.RequestID, OperationScopeID: request.OperationScopeID, AuthContext: request.AuthContext, Success: true}
}

func failure(request wire.Request, code, message, outcome string) wire.Response {
	response := reply(request)
	response.Success = false
	response.Error = &wire.Failure{Code: code, Message: message, Outcome: outcome}
	return response
}

// laneKey names the lane of a request. A message step reads and writes only
// the session row its request names, so steps for different rows never
// conflict and run in separate lanes. Every registration writes the
// operation's allocator row, and a profile request may create the identity
// row that registrations read, so these share the operation's lane:
// registrations that ran at once would conflict in storage, and the agents
// would have to register again.
func laneKey(request wire.Request) string {
	if request.Method == wire.Open || request.Method == wire.Seal {
		return "row:" + request.StateID
	}
	return operationLane
}

// enter returns the operation's entry and the lane of one request, adding
// them if needed. A lane stays while any request runs or waits in it. An
// operation entry stays while any request is inside it, and after that only
// if it keeps an open server. A request that opened nothing, for example
// because storage refused its authorization context, leaves nothing behind.
func (e *Engine) enter(id int, key string) (*operation, *lane) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil, nil
	}
	op := e.operations[id]
	if op == nil {
		op = &operation{id: id, lineage: Lineage(e.config.Namespace, e.config.ServerKID, id), lanes: map[string]*lane{}}
		e.operations[id] = op
	}
	ln := op.lanes[key]
	if ln == nil {
		ln = &lane{key: key, gate: make(chan struct{}, 1)}
		op.lanes[key] = ln
	}
	op.refs++
	ln.refs++
	e.active.Add(1)
	return op, ln
}

// leave ends a request's use of op and ln, after it released the lane and
// returned its server.
func (e *Engine) leave(op *operation, ln *lane) {
	defer e.active.Done()
	e.mu.Lock()
	defer e.mu.Unlock()
	op.refs--
	ln.refs--
	if ln.refs == 0 {
		delete(op.lanes, ln.key)
	}
	// Once the engine is closed, Close owns the idle servers.
	if !e.closed && op.refs == 0 && len(op.idle) == 0 {
		delete(e.operations, op.id)
	}
}

// Handle answers one authenticated provider request. The request's transient
// auth context never enters storage.
func (e *Engine) Handle(ctx context.Context, request wire.Request) wire.Response {
	if err := wirecheck.Request(request); err != nil {
		return failure(request, "invalid_input", err.Error(), wire.OutcomeRejected)
	}
	if len(request.Message) > MaxProviderMessageBytes {
		return failure(request, "invalid_input", "provider message exceeds Beaconcrypt frame limit", wire.OutcomeRejected)
	}
	if request.Scheme != "" && !isBeaconcryptScheme(request.Scheme) {
		return failure(request, "invalid_input", "unsupported cryptographic scheme", wire.OutcomeRejected)
	}
	if request.Namespace != "" && request.Namespace != e.config.Namespace {
		return failure(request, "unavailable_session", "state scope does not match this provider", wire.OutcomeRejected)
	}
	if request.Method == wire.PrepareProfile {
		// This provider has no request-selected identity or algorithm knobs.
		var config map[string]json.RawMessage
		if !isBeaconcryptScheme(request.Scheme) || len(request.ProviderJSON) > 0 && (json.Unmarshal(request.ProviderJSON, &config) != nil || len(config) != 0) {
			return failure(request, "invalid_input", "unsupported profile configuration", wire.OutcomeRejected)
		}
	}
	op, ln := e.enter(request.OperationScopeID, laneKey(request))
	if op == nil {
		return failure(request, "owner_unavailable", "provider is closed", wire.OutcomeUnresolved)
	}
	defer e.leave(op, ln)
	if !e.admit(ctx, op, ln) {
		// Nothing ran, but the condition is transient: Mythic keeps a reply it
		// could not seal and sends the same request again.
		return failure(request, "busy", "session or operation is serving other requests; this request had no effect", wire.OutcomeUnresolved)
	}
	defer ln.release()
	switch request.Method {
	case wire.PrepareProfile:
		return e.prepareProfile(ctx, op, request)
	case wire.BeginSession:
		return e.beginSession(ctx, op, request)
	case wire.Open, wire.Seal:
		return e.message(ctx, op, request)
	}
	return failure(request, "invalid_input", "unsupported operation", wire.OutcomeRejected)
}

// admit takes the request's lane. A request takes a free lane at once. For a
// busy one it waits, if one of the places to wait is free (see
// MaxWaitingRequests, maxWaitingPerOperation and maxWaitingPerLane), and is
// refused at once otherwise. A request with a deadline waits for at most
// 1/admissionShare of the time it has left on arrival, and never more than
// maxAdmissionWait, and is refused after that. An admitted request therefore
// keeps the rest of its budget for its own work: one that started its storage
// calls with almost no time left would run into the transport's timeout,
// which ends the process for every operation.
func (e *Engine) admit(ctx context.Context, op *operation, ln *lane) bool {
	wait := ctx
	if deadline, ok := ctx.Deadline(); ok {
		var cancel context.CancelFunc
		wait, cancel = context.WithDeadline(ctx, time.Now().Add(admissionWait(time.Until(deadline))))
		defer cancel()
	}
	if wait.Err() != nil {
		return false
	}
	select {
	case ln.gate <- struct{}{}:
		return true
	default:
	}
	if !e.startWaiting(op, ln) {
		return false
	}
	defer e.stopWaiting(op, ln)
	select {
	case ln.gate <- struct{}{}:
		return true
	case <-wait.Done():
		return false
	}
}

// admissionWait is how long a request with remaining time left may wait for
// its lane.
func admissionWait(remaining time.Duration) time.Duration {
	return min(remaining/admissionShare, maxAdmissionWait)
}

// startWaiting takes a place to wait in ln, if one is free.
func (e *Engine) startWaiting(op *operation, ln *lane) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.waiting >= MaxWaitingRequests || op.waiting >= maxWaitingPerOperation || ln.waiting >= maxWaitingPerLane {
		return false
	}
	e.waiting++
	op.waiting++
	ln.waiting++
	return true
}

func (e *Engine) stopWaiting(op *operation, ln *lane) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.waiting--
	op.waiting--
	ln.waiting--
}

func (ln *lane) release() { <-ln.gate }

// acquire gives a request a server that no other request uses until release
// returns it: an idle one, or one it opens, creating the operation's identity
// only when create is set. reused reports an idle server, whose opening made
// no storage call for this request. Storage calls of the server use ctx.
func (e *Engine) acquire(ctx context.Context, op *operation, create bool) (w *worker, reused bool, err error) {
	e.mu.Lock()
	if n := len(op.idle); n > 0 {
		w, op.idle = op.idle[n-1], op.idle[:n-1]
	}
	e.mu.Unlock()
	if w != nil {
		w.rows.bind(ctx)
		return w, true, nil
	}
	rows := newRowAdapter(e.store, e.config.Namespace)
	rows.bind(ctx)
	w, err = e.open(op, rows, create)
	if err != nil {
		return nil, false, err
	}
	return w, false, nil
}

// release returns a server that acquire gave, keeping it open for later
// requests unless the engine is closed or enough servers are idle.
func (e *Engine) release(op *operation, w *worker) {
	w.rows.unbind()
	e.mu.Lock()
	keep := !e.closed && len(op.idle) < maxIdleServers
	if keep {
		op.idle = append(op.idle, w)
	}
	e.mu.Unlock()
	if !keep {
		w.server.Close()
	}
}

// open opens a server of the operation over rows, creating its identity only
// when create is set. Opening reads exactly the identity row, which
// identifies it.
func (e *Engine) open(op *operation, rows *rowAdapter, create bool) (*worker, error) {
	server, err := e.factory.Open(rows, op.lineage)
	identity := rows.readIDs()
	if errors.Is(err, ErrMissingIdentity) && len(identity) == 1 && len(rows.absentReads()) == 1 {
		if !create {
			return nil, errNotProvisioned
		}
		rows.createOnly = true
		server, err = e.factory.Create(e.config.ServerKID, rows, op.lineage)
		rows.createOnly = false
		if err != nil {
			// Another request or provider may have created the identity first.
			server, err = e.factory.Open(rows, op.lineage)
			identity = rows.readIDs()
		}
	}
	if err != nil {
		return nil, err
	}
	if len(identity) != 1 {
		server.Close()
		return nil, errors.New("opening the server did not read exactly its identity row")
	}
	publicKey, err := server.IdentityPK()
	if err != nil || len(publicKey) == 0 {
		server.Close()
		return nil, errors.New("cannot obtain server identity")
	}
	mldsaKey, err := server.MLDSAPublicKey()
	if err != nil || len(mldsaKey) == 0 {
		server.Close()
		return nil, errors.New("cannot obtain server ML-DSA key")
	}
	return &worker{server: server, rows: rows, identityID: identity[0], identityPK: publicKey, mldsaPK: mldsaKey}, nil
}

// prepareProfile returns the same material for every profile of an operation,
// so it keeps no record and saves no result. Opening a server reads its
// identity row; an idle server needs no storage, so the row is loaded anyway,
// because Mythic authorizes a request only through its storage calls.
func (e *Engine) prepareProfile(ctx context.Context, op *operation, request wire.Request) wire.Response {
	w, reused, err := e.acquire(ctx, op, true)
	if err != nil {
		return failure(request, "owner_unavailable", "operation server is unavailable", wire.OutcomeUnresolved)
	}
	defer e.release(op, w)
	if reused {
		if _, err := e.store.Load(ctx, wire.StateKey{Namespace: e.config.Namespace, StateID: w.identityID}); err != nil {
			return failure(request, "owner_unavailable", "operation server is unavailable", wire.OutcomeUnresolved)
		}
	}
	// The material carries the ML-DSA-65 key that beacons pin to
	// authenticate registration responses.
	material, _ := json.Marshal(struct {
		Version              int    `json:"version"`
		ServerKID            string `json:"server_kid"`
		ServerPublicKey      []byte `json:"server_public_key"`
		ServerMLDSAPublicKey []byte `json:"server_mldsa_public_key"`
	}{materialVersion, strconv.FormatUint(e.config.ServerKID, 10), w.identityPK, w.mldsaPK})
	response := reply(request)
	response.ProfileRef, response.Namespace, response.StateID = profileRef(op.id), e.config.Namespace, w.identityID
	// Builders read this material from agent_config; the API has no other
	// field for it.
	response.AgentConfig = material
	return response
}

// requestDigest hashes the encoded request with transient authorization
// cleared. It must keep producing the digests of results already saved in
// Mythic, so the encoding is wire.Request's JSON and must not change.
// encoding/json compacts RawMessage whitespace; member order and values still
// affect the digest, so retries must preserve their original input.
func requestDigest(r wire.Request) (string, error) {
	r.AuthContext = ""
	data, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// savedResult returns the result saved for an identical earlier request, a
// failure for a reused request ID or an unreachable store, or nil when the
// request is new.
func (e *Engine) savedResult(ctx context.Context, stateID string, request wire.Request, digest string) *wire.Response {
	saved, err := e.store.LookupResult(ctx, wire.LookupResultRequest{StateKey: wire.StateKey{Namespace: e.config.Namespace, StateID: stateID}, RequestID: request.RequestID, InputDigest: digest})
	var response wire.Response
	switch {
	case err == nil:
		response = restoreResponse(request, saved.Result)
	case errors.Is(err, wirecheck.ErrRequestConflict):
		response = failure(request, "request_conflict", "request ID has different immutable input", wire.OutcomeRejected)
	case errors.Is(err, wirecheck.ErrNotFound):
		return nil
	default:
		response = failure(request, "storage_unavailable", "cannot determine the prior request outcome", wire.OutcomeUnresolved)
	}
	return &response
}

// definite reports whether a storage error proves that nothing was applied.
func definite(err error) bool {
	return errors.Is(err, wirecheck.ErrPreconditionFailed) || errors.Is(err, wirecheck.ErrRequestConflict) || errors.Is(err, wirecheck.ErrInvalidInput) || errors.Is(err, wirecheck.ErrNotFound)
}

// settle turns a finished server call into a response. A result the store
// saved wins over the call's own output. An uncertain commit is reconciled
// through get_result. retry reports a commit that found a row changed by
// another writer; nothing was applied and the step can run again.
func (e *Engine) settle(ctx context.Context, w *worker, request wire.Request, digest, resultRow string, output []byte, err error) (response wire.Response, retry bool) {
	outcome := w.rows.outcome
	switch {
	case outcome.cached != nil:
		return restoreResponse(request, outcome.cached), false
	case outcome.result != nil:
		// The commit applied, so its saved result stands even if the library
		// reported a later error.
		return restoreResponse(request, outcome.result), false
	case err == nil:
		return restoreResponse(request, output), false
	case !outcome.sent || outcome.err == nil:
		// The call failed before its commit: a storage read or a native error.
		// Nothing was applied, but the cause may be transient.
		return failure(request, "native_failure", "operation failed before its commit", wire.OutcomeUnresolved), false
	case errors.Is(outcome.err, wirecheck.ErrPreconditionFailed):
		return wire.Response{}, true
	case errors.Is(outcome.err, wirecheck.ErrRequestConflict):
		return failure(request, "request_conflict", "request ID has different immutable input", wire.OutcomeRejected), false
	case definite(outcome.err):
		return failure(request, "storage_rejected", "storage refused the operation commit", wire.OutcomeRejected), false
	}
	if saved := e.savedResult(ctx, resultRow, request, digest); saved != nil {
		return *saved, false
	}
	return failure(request, "storage_unavailable", "operation commit remains unresolved", wire.OutcomeUnresolved), false
}

func (e *Engine) beginSession(ctx context.Context, op *operation, request wire.Request) wire.Response {
	if request.ProfileRef != profileRef(op.id) {
		return failure(request, "unavailable_profile", "profile does not belong to this operation", wire.OutcomeRejected)
	}
	var staging struct {
		Action    string `json:"action"`
		SessionID string `json:"session_id"`
		Data      string `json:"data"`
	}
	if json.Unmarshal(request.Message, &staging) != nil || staging.Action != "staging" || strings.TrimSpace(staging.SessionID) == "" || len(staging.SessionID) > 1024 {
		return failure(request, "invalid_input", "invalid staging request", wire.OutcomeRejected)
	}
	registration, err := base64.StdEncoding.Strict().DecodeString(staging.Data)
	if err != nil || len(registration) == 0 {
		return failure(request, "invalid_input", "invalid registration encoding", wire.OutcomeRejected)
	}
	w, _, err := e.acquire(ctx, op, false)
	if err != nil {
		if errors.Is(err, errNotProvisioned) {
			return failure(request, "unavailable_profile", "operation has no prepared profile", wire.OutcomeRejected)
		}
		return failure(request, "owner_unavailable", "operation server is unavailable", wire.OutcomeUnresolved)
	}
	defer e.release(op, w)
	if request.StateID != "" && request.StateID != w.identityID {
		return failure(request, "unavailable_profile", "profile state does not belong to this operation", wire.OutcomeRejected)
	}
	digest, err := requestDigest(request)
	if err != nil {
		return failure(request, "invalid_input", "cannot digest request", wire.OutcomeRejected)
	}
	// The result is saved against the identity row, which exists before any
	// registration.
	if saved := e.savedResult(ctx, w.identityID, request, digest); saved != nil {
		return *saved
	}
	initial, _ := json.Marshal(struct {
		Action    string `json:"action"`
		Status    string `json:"status"`
		UUID      string `json:"uuid"`
		SessionID string `json:"session_id"`
	}{"staging", "success", request.NextUUID, staging.SessionID})
	var refused, malformed, completing bool
	var problem string
	output, err := w.server.RegistrationTransaction(func(session Session) (Decision, error) {
		accepted, err := session.AcceptRegistration(registration)
		if errors.Is(err, ErrInvalidRegistration) {
			malformed = true
		}
		if err != nil {
			return Decision{}, err
		}
		if !accepted {
			// The library refuses an unauthentic registration and one whose
			// replay marker exists: accepted before, possibly by an attempt
			// interrupted before completion.
			refused = true
			return Decision{Data: []byte{}}, nil
		}
		return Decision{Continue: true}, nil
	}, func(session Session, _ []byte) ([]byte, error) {
		// Completion runs only after acceptance has committed.
		completing = true
		transition, err := session.CompleteRegistration(initial)
		if err != nil {
			return nil, err
		}
		if !transition.HasMessage || len(transition.Data) == 0 {
			problem = "native registration produced no response"
			return nil, errRejected
		}
		// Completion reads the allocator and the new peer's row, which must be
		// absent. That row is the session's state.
		created := w.rows.absentReads()
		if len(created) != 1 {
			problem = "registration did not create exactly one peer row"
			return nil, errRejected
		}
		outer, _ := json.Marshal(struct {
			Action    string `json:"action"`
			UUID      string `json:"uuid"`
			SessionID string `json:"session_id"`
			Data      string `json:"data"`
		}{"staging", request.NextUUID, staging.SessionID, base64.StdEncoding.EncodeToString(transition.Data)})
		response := reply(request)
		response.AuthContext = ""
		response.ProfileRef, response.SessionRef, response.Namespace, response.StateID, response.Message = request.ProfileRef, sessionRef(transition.KeyID), e.config.Namespace, created[0], outer
		encoded, err := json.Marshal(response)
		if err != nil || len(encoded) > wirecheck.MaxResultBytes {
			problem = "registration result cannot be saved"
			return nil, errRejected
		}
		w.rows.attach(wire.ResultRecord{StateID: w.identityID, RequestID: request.RequestID, InputDigest: digest, Result: encoded})
		return encoded, nil
	})
	// Apart from a malformed registration, each refusal below follows an
	// acceptance that committed or was refused, so the registration cannot be
	// used again: the agent must register anew.
	switch {
	case malformed:
		return failure(request, "invalid_input", "invalid registration", wire.OutcomeRejected)
	case refused:
		return failure(request, "registration_refused", "registration is not authentic or was already accepted; the agent must register again", wire.OutcomeRejected)
	case problem != "":
		return failure(request, "native_failure", problem, wire.OutcomeRejected)
	case completing && err != nil && !w.rows.outcome.sent:
		return failure(request, "registration_failed", "registration failed after acceptance; the agent must register again", wire.OutcomeRejected)
	}
	response, retry := e.settle(ctx, w, request, digest, w.identityID, output, err)
	if retry {
		// Another writer changed a registration row; this registration's
		// acceptance may already have consumed it.
		return failure(request, "registration_conflict", "registration conflicted with a concurrent writer; the agent must register again", wire.OutcomeRejected)
	}
	return response
}

func (e *Engine) message(ctx context.Context, op *operation, request wire.Request) wire.Response {
	keyID, ok := sessionKeyID(request.SessionRef)
	if !ok || !validRowStateID(request.StateID) || request.Namespace != e.config.Namespace || request.ProfileRef != "" && request.ProfileRef != profileRef(op.id) {
		return failure(request, "unavailable_session", "session reference is not valid for this operation", wire.OutcomeRejected)
	}
	w, _, err := e.acquire(ctx, op, false)
	if err != nil {
		if errors.Is(err, errNotProvisioned) {
			return failure(request, "unavailable_session", "operation has no sessions", wire.OutcomeRejected)
		}
		return failure(request, "owner_unavailable", "operation server is unavailable", wire.OutcomeUnresolved)
	}
	defer e.release(op, w)
	digest, err := requestDigest(request)
	if err != nil {
		return failure(request, "invalid_input", "cannot digest request", wire.OutcomeRejected)
	}
	// Results are saved against the session's own row.
	if saved := e.savedResult(ctx, request.StateID, request, digest); saved != nil {
		return *saved
	}
	native := func(session Session) (Transition, error) { return session.Encrypt(keyID, request.Message) }
	rejection := "send_rejected"
	if request.Method == wire.Open {
		advertised, err := e.factory.SenderKeyID(request.Message)
		if err != nil || advertised != keyID {
			return failure(request, "route_mismatch", "packet does not belong to the routed session", wire.OutcomeRejected)
		}
		native = func(session Session) (Transition, error) { return session.Decrypt(request.Message) }
		rejection = "authentication_failed"
	}
	for range commitAttempts {
		var refusal *wire.Response
		refuse := func(code, message string) {
			response := failure(request, code, message, wire.OutcomeRejected)
			refusal = &response
		}
		output, err := w.server.Transaction(func(session Session) ([]byte, error) {
			transition, err := native(session)
			if err != nil {
				return nil, err
			}
			// A step that reads a row reads exactly the row the session
			// reference names, and one with any effect must have read it. A
			// state ID of another session, or of another operation's lineage,
			// fails here and nothing is committed. The library rejects some
			// input, such as an oversized message, before reading any row.
			reads := w.rows.readIDs()
			if len(reads) > 1 || len(reads) == 1 && reads[0] != request.StateID || len(reads) == 0 && (transition.HasMessage || transition.Changed) {
				refuse("unavailable_session", "session state does not match its reference")
				return nil, errRejected
			}
			if transition.HasMessage && transition.KeyID != keyID {
				refuse("identity_mismatch", "authenticated peer differs from the routed session")
				return nil, errRejected
			}
			response := reply(request)
			response.SessionRef, response.Namespace, response.StateID = request.SessionRef, request.Namespace, request.StateID
			switch {
			case transition.HasMessage && len(transition.Data) <= MaxProviderMessageBytes:
				response.Message = transition.Data
			case transition.Changed:
				// The step consumed a key without a usable message. Its state
				// change is saved with this failure; the session continues.
				response = failure(request, "native_failure", "native step changed state without a usable message", wire.OutcomeRejected)
			default:
				// An unchanged rejection, such as a replayed or forged frame,
				// has nothing to commit.
				refuse(rejection, "native library rejected the message")
				return []byte{}, nil
			}
			response.AuthContext = ""
			encoded, err := json.Marshal(response)
			if err != nil || len(encoded) > wirecheck.MaxResultBytes {
				return nil, errors.New("operation result cannot be saved")
			}
			w.rows.attach(wire.ResultRecord{StateID: request.StateID, RequestID: request.RequestID, InputDigest: digest, Result: encoded})
			return encoded, nil
		})
		if refusal != nil {
			return *refusal
		}
		response, retry := e.settle(ctx, w, request, digest, request.StateID, output, err)
		if !retry {
			return response
		}
	}
	return failure(request, "storage_conflict", "session state kept changing during the request", wire.OutcomeUnresolved)
}

func restoreResponse(request wire.Request, raw json.RawMessage) wire.Response {
	var response wire.Response
	if json.Unmarshal(raw, &response) != nil || response.APIVersion != wire.APIVersion || response.OperationScopeID != request.OperationScopeID {
		return failure(request, "invalid_result", "saved request result is invalid", wire.OutcomeUnresolved)
	}
	if id, err := uuid.Parse(response.RequestID); err != nil || id.String() != response.RequestID {
		return failure(request, "invalid_result", "saved request identifier is invalid", wire.OutcomeUnresolved)
	}
	response.RequestID, response.AuthContext = request.RequestID, request.AuthContext
	if !response.Success {
		if response.Error == nil || response.Error.Code == "" || response.Error.Outcome != "" && response.Error.Outcome != wire.OutcomeRejected && response.Error.Outcome != wire.OutcomeUnresolved {
			return failure(request, "invalid_result", "saved failure is invalid", wire.OutcomeUnresolved)
		}
		// Validate checks payload bounds and routing only on successful replies.
		// Check those fields independently before preserving a business failure.
		check := response
		check.Success, check.Error = true, nil
		checkRequest := request
		checkRequest.Method = ""
		if err := wirecheck.Response(check, checkRequest); err != nil {
			return failure(request, "invalid_result", "saved failure does not match", wire.OutcomeUnresolved)
		}
	} else if err := wirecheck.Response(response, request); err != nil {
		return failure(request, "invalid_result", "saved request result does not match", wire.OutcomeUnresolved)
	}
	return response
}

// Close refuses new requests, waits for the requests inside the engine to
// finish, and closes every server.
func (e *Engine) Close() {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	e.closed = true
	e.mu.Unlock()
	// Requests that finish from now on close their servers themselves.
	e.active.Wait()
	e.mu.Lock()
	var idle []*worker
	for _, op := range e.operations {
		idle = append(idle, op.idle...)
		op.idle = nil
	}
	e.mu.Unlock()
	for _, w := range idle {
		w.server.Close()
	}
}
