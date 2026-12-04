package provider

import (
	"testing"

	"github.com/0xd6cb6d73/mythic-beaconcrypt/internal/engine"
	"github.com/0xd6cb6d73/mythic-beaconcrypt/internal/transport"
)

// A request waiting for a busy operation holds one of the transport's
// workers. The engine must leave some free, or requests waiting for one
// operation delay every other operation's requests in the queue.
func TestWaitingRequestsLeaveTransportWorkersFree(t *testing.T) {
	if engine.MaxWaitingRequests >= transport.ConcurrentRPCWorkers {
		t.Fatalf("%d requests may wait, but only %d workers serve requests", engine.MaxWaitingRequests, transport.ConcurrentRPCWorkers)
	}
}
