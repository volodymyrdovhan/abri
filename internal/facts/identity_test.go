package facts

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

const (
	sentinelHash   = "SENTINELHASH0123456789"
	sentinelCommit = "SENTINELCOMMIT9876543210"
)

func TestIdentityNeverPrints(t *testing.T) {
	id := NewIdentity(ContentIdentityObserved, "", sentinelHash, sentinelCommit)
	if id.ContentHash() != sentinelHash || id.InstallCommit() != sentinelCommit {
		t.Fatal("the accessors must return the digests for the snapshot and the comparison")
	}
	holder := struct {
		ID  Identity
		Ptr *Identity
		Map Identities
	}{ID: id, Ptr: &id, Map: Identities{"fact": id}}

	var logged bytes.Buffer
	slog.New(slog.NewTextHandler(&logged, nil)).Info("identity", "id", id, "holder", holder, "map", holder.Map)
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("identity", "id", id, "map", holder.Map)

	encoded, err := json.Marshal(holder)
	if err != nil {
		t.Fatal(err)
	}
	if indented, err := json.MarshalIndent(holder.Map, "", "  "); err != nil {
		t.Fatal(err)
	} else {
		encoded = append(encoded, indented...)
	}

	outputs := map[string]string{
		"%v": fmt.Sprintf("%v %v %v", id, &id, holder), "%+v": fmt.Sprintf("%+v %+v", id, holder),
		"%#v": fmt.Sprintf("%#v %#v", id, holder), "%s": fmt.Sprintf("[%s]", id),
		"%q": fmt.Sprintf("%q", id), "%x": fmt.Sprintf("%x", id),
		"slog": logged.String(), "json": string(encoded),
	}
	for how, out := range outputs {
		for _, secret := range []string{sentinelHash, sentinelCommit} {
			if strings.Contains(out, secret) {
				t.Errorf("%s printed a digest: %s", how, out)
			}
		}
	}
}

func TestIdentityOnlyObservedHoldsDigests(t *testing.T) {
	for _, state := range []ContentIdentity{ContentIdentityNone, ContentIdentityUnknown} {
		id := NewIdentity(state, IdentityReasonMember, sentinelHash, sentinelCommit)
		if id.ContentHash() != "" || id.InstallCommit() != "" {
			t.Errorf("state %q kept a digest", state)
		}
		if id.State() != state || id.Reason() != IdentityReasonMember {
			t.Errorf("state %q lost its state or reason: %q %q", state, id.State(), id.Reason())
		}
	}
}
