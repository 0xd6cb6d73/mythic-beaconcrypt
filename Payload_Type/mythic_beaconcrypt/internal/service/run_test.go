package service

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0xd6cb6d73/mythic-beaconcrypt/internal/engine"
	"github.com/0xd6cb6d73/mythic-beaconcrypt/internal/storage"
	testbroker "github.com/0xd6cb6d73/mythic-beaconcrypt/internal/testsupport/broker"
	"github.com/0xd6cb6d73/mythic-beaconcrypt/internal/testsupport/mythicstore"
	"github.com/0xd6cb6d73/mythic-beaconcrypt/internal/wirecheck"
	wire "github.com/MythicMeta/MythicContainer/cryptoproviderstructs"
	"github.com/MythicMeta/MythicContainer/rabbitmq"
	"github.com/google/uuid"
	amqp "github.com/rabbitmq/amqp091-go"
)

type lifecycleConfig struct {
	Config
	Engine engine.Config
}

// This exercises process composition and queue lifecycle, with no native
// cryptography or duplicated session/ratchet tests. The fake Mythic peer speaks
// the JSON storage wire protocol and SDK authorization headers through real RabbitMQ.
func TestRunLifecycleOverAMQP(t *testing.T) {
	address := os.Getenv("BEACONCRYPT_AMQP_TEST_URL")
	if address == "" {
		t.Skip("set BEACONCRYPT_AMQP_TEST_URL to an isolated RabbitMQ broker")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	peer, err := testbroker.Connect(ctx, address)
	if err != nil {
		t.Fatal(err)
	}
	defer closeLifecycleBroker(t, peer)
	config := lifecycleConfig{Config: Config{Name: "beaconcrypt-test-" + uuid.NewString(), AMQPURL: address, RPCTimeout: 2 * time.Second, Description: "Lifecycle test provider", Version: "1.0.0"}, Engine: engine.Config{Namespace: "test", ResultRetentionSeconds: 3600}}
	config.Capabilities = wire.Capabilities{APIVersion: wire.APIVersion, Schemes: []string{engine.Scheme}, Establishment: "single_round", SessionPersistence: "durable", MaxMessageBytes: engine.MaxProviderMessageBytes, ResultRetentionSeconds: config.Engine.ResultRetentionSeconds}
	route := wire.RoutingKey(config.Name)
	var syncs atomic.Int32
	_, err = peer.ConsumeRPC(ctx, SyncRoute, func(ctx context.Context, body []byte) ([]byte, error) {
		var message struct {
			ContainerVersion string `json:"container_version"`
			Container        struct {
				Name         string            `json:"name"`
				Type         string            `json:"type"`
				Capabilities wire.Capabilities `json:"crypto_capabilities"`
			} `json:"consuming_container"`
		}
		if err := json.Unmarshal(body, &message); err != nil {
			return nil, err
		}
		if message.ContainerVersion != ContainerVersion || message.Container.Name != config.Name || message.Container.Type != "crypto" || message.Container.Capabilities.MaxMessageBytes != engine.MaxProviderMessageBytes {
			return nil, errors.New("invalid crypto worker sync")
		}
		probe, err := testbroker.Connect(ctx, address)
		if err != nil {
			return nil, err
		}
		defer closeLifecycleBroker(t, probe)
		for _, queue := range []string{route, config.Name + "_consuming_container_rpc_resync", config.Name + "_container_on_start"} {
			noop := func(context.Context, []byte) ([]byte, error) { return []byte(`{}`), nil }
			var probeErr error
			if strings.HasSuffix(queue, "_container_on_start") {
				_, probeErr = probe.ConsumeDirect(ctx, queue, noop)
			} else {
				_, probeErr = probe.ConsumeRPC(ctx, queue, noop)
			}
			var amqpError *amqp.Error
			if !errors.As(probeErr, &amqpError) || amqpError.Code != amqp.ResourceLocked {
				return nil, fmt.Errorf("worker did not exclusively bind lifecycle queue %s: %w", queue, probeErr)
			}
		}
		syncs.Add(1)
		return []byte(`{"success":true}`), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	durable := mythicstore.New()
	durable.CheckContext = func(ctx context.Context) error {
		if token, ok := rabbitmq.AuthTokenFromContext(ctx); !ok || token != "mctx_lifecycle-campaign-17" {
			return errors.New("storage call lost transient Mythic authorization header")
		}
		if syncs.Load() == 0 {
			return errors.New("storage used before worker sync")
		}
		return nil
	}
	_, err = peer.ConsumeRPC(ctx, storage.Route, func(ctx context.Context, body []byte) ([]byte, error) {
		return durable.Handle(ctx, config.Name, body)
	})
	if err != nil {
		t.Fatal(err)
	}
	worker := startLifecycleWorker(t, ctx, config, "create")
	waitForLifecycleSync(t, ctx, worker, &syncs, 1)
	if stats := durable.Stats(); stats != (mythicstore.Stats{}) {
		t.Fatalf("startup used storage before profile preparation: %+v", stats)
	}
	duplicate := startLifecycleWorker(t, ctx, config, "duplicate")
	duplicate.wait(t)
	if stats := durable.Stats(); stats != (mythicstore.Stats{}) {
		t.Fatal("duplicate SDK worker used storage before acquiring exclusive queues")
	}
	invalidReply, err := peer.Call(ctx, route, []byte(`{"success":true}`))
	if err != nil {
		t.Fatal(err)
	}
	var rejected struct {
		Success bool `json:"success"`
	}
	if json.Unmarshal(invalidReply, &rejected) != nil || rejected.Success {
		t.Fatal("input without Mythic authorization was accepted")
	}
	// Preparing a profile crosses SDK RPC and the JSON storage API: it creates
	// the operation's identity rows in one commit, retaining only business data.
	accepted := wire.Request{APIVersion: wire.APIVersion, RequestID: uuid.NewString(), OperationScopeID: 17, Method: wire.PrepareProfile, Scheme: engine.Scheme, AuthContext: "mctx_lifecycle-campaign-17"}
	requestCtx := rabbitmq.NewContextWithAuthToken(ctx, accepted.AuthContext)
	var response wire.Response
	acceptedJSON, err := json.Marshal(accepted)
	if err != nil {
		t.Fatal(err)
	}
	acceptedReply, err := peer.Call(requestCtx, route, acceptedJSON)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(acceptedReply, &response); err != nil {
		t.Fatal(err)
	}
	if err = wirecheck.Response(response, accepted); err != nil || !response.Success {
		t.Fatalf("prepare profile: %+v %v", response.Error, err)
	}
	created := response
	if rows := durable.Rows("test"); len(rows) != 2 || rows[created.StateID].Revision != 1 || durable.Stats().Commits != 1 {
		t.Fatalf("profile preparation did not create exactly one identity: %d rows, %+v", len(rows), durable.Stats())
	}
	resync, err := peer.Call(ctx, config.Name+"_consuming_container_rpc_resync", []byte(`{"name":"`+config.Name+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	if string(resync) != `{"success":true}` || syncs.Load() != 2 {
		t.Fatalf("resync did not use registered crypto lifecycle: %s", resync)
	}
	if err = peer.Publish(ctx, config.Name+"_container_on_start", []byte(`{"container_name":"`+config.Name+`","apitoken":"startup-token-must-not-be-retained"}`)); err != nil {
		t.Fatal(err)
	}
	// Closing the captured SDK connection must stop this worker; an SDK
	// reconnect must never preserve a live native server in the same process.
	worker.control(t, "disconnect")
	worker.wait(t)

	// After a restart the operation's rows are opened, not created again, and
	// only when a request needs them.
	restored := startLifecycleWorker(t, ctx, config, "restore")
	waitForLifecycleSync(t, ctx, restored, &syncs, 3)
	commits := durable.Stats().Commits
	retried, err := peer.Call(requestCtx, route, acceptedJSON)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(retried, &response); err != nil {
		t.Fatal(err)
	}
	if !response.Success || response.StateID != created.StateID || !bytes.Equal(response.AgentConfig, created.AgentConfig) || durable.Stats().Commits != commits {
		t.Fatal("restarted worker did not return the same profile material from the stored identity")
	}
	restored.control(t, "stop")
	restored.wait(t)

	for stateID, row := range durable.Rows("test") {
		if strings.Contains(string(row.StateBlob), accepted.AuthContext) || strings.Contains(string(row.StateBlob), "startup-token-must-not-be-retained") || strings.Contains(stateID, accepted.AuthContext) {
			t.Fatal("transient authorization persisted in provider state")
		}
	}
}

// SDK connections and queue registrations are process-wide singletons. Each
// lifecycle starts in a fresh test subprocess, exactly as the deployed worker.
func TestSDKLifecycleWorker(t *testing.T) {
	mode := os.Getenv("BEACONCRYPT_INTERNAL_TEST_WORKER")
	if mode == "" {
		t.Skip("subprocess helper")
	}
	var config lifecycleConfig
	if err := json.Unmarshal([]byte(os.Getenv("BEACONCRYPT_INTERNAL_TEST_CONFIG")), &config); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	go func() {
		input := bufio.NewScanner(os.Stdin)
		for input.Scan() {
			switch input.Text() {
			case "stop":
				cancel()
				return
			case "disconnect":
				conn, err := rabbitmq.RabbitMQConnection.GetConnection()
				if err == nil {
					_ = conn.CloseDeadline(time.Now().Add(time.Second))
				}
				return
			}
		}
	}()
	factory := &lifecycleFactory{}
	err := Run(ctx, config.Config, func(store storage.Store) (Backend, error) {
		return engine.New(config.Engine, factory, store)
	})
	switch mode {
	case "create":
		if err == nil || factory.created.Load() != 1 || factory.opened.Load() != 1 {
			t.Fatalf("lazy creation failed: error=%v created=%d opened=%d", err, factory.created.Load(), factory.opened.Load())
		}
	case "restore":
		if err == nil || factory.created.Load() != 0 || factory.opened.Load() != 1 {
			t.Fatalf("restored SDK worker lifecycle failed: error=%v created=%d opened=%d", err, factory.created.Load(), factory.opened.Load())
		}
	case "duplicate":
		if err == nil || factory.created.Load() != 0 || factory.opened.Load() != 0 {
			t.Fatalf("duplicate worker reached native state: error=%v created=%d opened=%d", err, factory.created.Load(), factory.opened.Load())
		}
	default:
		t.Fatal("unexpected subprocess mode")
	}
}

func waitForLifecycleSync(t *testing.T, ctx context.Context, worker *lifecycleWorker, syncs *atomic.Int32, count int32) {
	t.Helper()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for syncs.Load() < count {
		select {
		case <-worker.done:
			t.Fatalf("SDK worker exited before sync: %s", worker.output.String())
		case <-ctx.Done():
			t.Fatal("SDK worker sync timed out")
		case <-ticker.C:
		}
	}
}

type lifecycleWorker struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	output bytes.Buffer
	done   chan struct{}
	err    error
}

func startLifecycleWorker(t *testing.T, ctx context.Context, config lifecycleConfig, mode string) *lifecycleWorker {
	t.Helper()
	encoded, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSDKLifecycleWorker$", "-test.timeout=25s")
	cmd.Env = append(os.Environ(), "BEACONCRYPT_INTERNAL_TEST_WORKER="+mode, "BEACONCRYPT_INTERNAL_TEST_CONFIG="+string(encoded))
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	worker := &lifecycleWorker{cmd: cmd, stdin: stdin, done: make(chan struct{})}
	cmd.Stdout, cmd.Stderr = &worker.output, &worker.output
	if err = cmd.Start(); err != nil {
		_ = stdin.Close()
		t.Fatal(err)
	}
	go func() { worker.err = cmd.Wait(); close(worker.done) }()
	t.Cleanup(func() { worker.cleanup(t) })
	return worker
}
func (w *lifecycleWorker) control(t *testing.T, command string) {
	t.Helper()
	if _, err := io.WriteString(w.stdin, command+"\n"); err != nil {
		t.Errorf("worker control: %v", err)
	}
}
func (w *lifecycleWorker) wait(t *testing.T) {
	t.Helper()
	select {
	case <-w.done:
		if w.err != nil {
			t.Fatalf("SDK subprocess failed: %v\n%s", w.err, w.output.String())
		}
	case <-time.After(8 * time.Second):
		if err := w.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			t.Errorf("kill stuck worker: %v", err)
		}
		<-w.done
		t.Fatalf("SDK subprocess did not terminate\n%s", w.output.String())
	}
}
func (w *lifecycleWorker) cleanup(t *testing.T) {
	t.Helper()
	select {
	case <-w.done:
	default:
		w.control(t, "stop")
		w.wait(t)
	}
	if err := w.stdin.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
		t.Errorf("close worker input: %v", err)
	}
}
func closeLifecycleBroker(t *testing.T, broker *testbroker.Broker) {
	t.Helper()
	if err := broker.Close(); err != nil && !errors.Is(err, amqp.ErrClosed) {
		t.Errorf("close test peer: %v", err)
	}
}

// lifecycleFactory reads and writes an identity row through the engine's row
// store, so profile preparation crosses the storage RPC. It has no protocol.
type lifecycleFactory struct{ created, opened atomic.Int32 }

func lifecycleIdentityKey(lineage [32]byte) []byte { return append([]byte("identity"), lineage[:]...) }

func lifecycleTransaction(store engine.RowStore, body func() error) error {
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

func (f *lifecycleFactory) Create(_ uint64, store engine.RowStore, lineage [32]byte) (engine.Server, error) {
	err := lifecycleTransaction(store, func() error {
		for _, key := range [][]byte{lifecycleIdentityKey(lineage), append([]byte("allocator"), lineage[:]...)} {
			if value, err := store.Load(key); err != nil || value != nil {
				return errors.Join(err, errors.New("lineage exists"))
			}
			if err := store.Store(key, []byte("test-native-row")); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	f.created.Add(1)
	return lifecycleServer{}, nil
}

func (f *lifecycleFactory) Open(store engine.RowStore, lineage [32]byte) (engine.Server, error) {
	f.opened.Add(1)
	err := lifecycleTransaction(store, func() error {
		value, err := store.Load(lifecycleIdentityKey(lineage))
		if err == nil && value == nil {
			err = engine.ErrMissingIdentity
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return lifecycleServer{}, nil
}

func (*lifecycleFactory) SenderKeyID([]byte) (uint64, error) {
	return 0, errors.New("not a protocol test")
}

type lifecycleServer struct{}

func (lifecycleServer) IdentityPK() ([]byte, error)     { return []byte("test-public-key"), nil }
func (lifecycleServer) MLDSAPublicKey() ([]byte, error) { return []byte("test-mldsa-key"), nil }
func (lifecycleServer) Transaction(func(engine.Session) ([]byte, error)) ([]byte, error) {
	return nil, errors.New("not a protocol test")
}
func (lifecycleServer) RegistrationTransaction(func(engine.Session) (engine.Decision, error), func(engine.Session, []byte) ([]byte, error)) ([]byte, error) {
	return nil, errors.New("not a protocol test")
}
func (lifecycleServer) Close() {}
