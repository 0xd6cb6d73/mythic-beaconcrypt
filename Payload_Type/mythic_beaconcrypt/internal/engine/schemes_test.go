package engine

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/0xd6cb6d73/mythic-beaconcrypt/internal/wire"
)

func TestCapabilitiesAdvertiseOneSchemeWithoutSharingSlices(t *testing.T) {
	owners := testCampaigns(t, Config{}, newCampaignMemoryStore(), &campaignFactory{})
	want := []string{"beaconcrypt"}
	for _, capabilities := range []wire.Capabilities{owners.Capabilities(), (&Engine{config: owners.config}).Capabilities()} {
		if err := capabilities.Validate(); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(capabilities.Schemes, want) {
			t.Fatalf("schemes=%v", capabilities.Schemes)
		}
		for _, scheme := range want {
			if !capabilities.Supports(scheme) {
				t.Fatalf("missing %s", scheme)
			}
		}
		capabilities.Schemes[0] = "changed"
	}
	if !reflect.DeepEqual(owners.Capabilities().Schemes, want) {
		t.Fatal("caller changed advertised schemes")
	}
	request := testRequest(wire.Describe)
	response := mustCampaign(t, owners, request)
	var described wire.Capabilities
	if err := json.Unmarshal(response.ProviderJSON, &described); err != nil || !reflect.DeepEqual(described.Schemes, want) {
		t.Fatalf("describe=%s err=%v", response.ProviderJSON, err)
	}
	// Only the protocol scheme is accepted; client backends are build choices.
	for _, scheme := range []string{"Native", "WASM", "native", "wasm", "Beaconcrypt", "other"} {
		request := campaignPrepare(7)
		request.Scheme = scheme
		requireFailure(t, owners.Handle(context.Background(), request), "invalid_input", "rejected")
	}
	if len(owners.owners) != 0 {
		t.Fatal("unsupported scheme provisioned a campaign")
	}
}
