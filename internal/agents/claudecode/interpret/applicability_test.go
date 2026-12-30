package interpret

import (
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

func TestApplicability(t *testing.T) {
	trusted := &claudecode.Trust{State: claudecode.Trusted}
	untrusted := &claudecode.Trust{State: claudecode.NotTrusted}
	unknownTrust := &claudecode.Trust{State: claudecode.TrustUnknown, Reason: facts.ReasonStateFileNotFound}
	user := layer{}
	shared := layer{project: true}
	local := layer{project: true, local: true}
	linked := layer{project: true, local: true, s: claudecode.Settings{ClaudeDirSymlink: true}}
	tests := []struct {
		name    string
		l       layer
		session facts.Session
		trust   *claudecode.Trust
		want    place
		reason  facts.Reason
	}{
		{"user always applies", user, facts.SessionHeadless, nil, placeKnown, ""},
		{"shared trusted interactive", shared, facts.SessionInteractive, trusted, placeKnown, ""},
		{"shared untrusted waits", shared, facts.SessionInteractive, untrusted, placeWaiting, ""},
		{"shared unknown trust is pending", shared, facts.SessionInteractive, unknownTrust, placePending, facts.ReasonStateFileNotFound},
		{"shared never headless", shared, facts.SessionHeadless, trusted, placeNever, ""},
		{"local trusted interactive", local, facts.SessionInteractive, trusted, placeKnown, ""},
		{"local untrusted depends on tracking", local, facts.SessionInteractive, untrusted, placePending, facts.ReasonLocalTrackingUnknown},
		{"local headless depends on tracking", local, facts.SessionHeadless, trusted, placePending, facts.ReasonLocalTrackingUnknown},
		{"local through a link follows the shared rules", linked, facts.SessionInteractive, untrusted, placeWaiting, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := placement(tt.l, tt.session, tt.trust); got.place != tt.want || got.reason != tt.reason {
				t.Errorf("placement = %+v, want place %d reason %q", got, tt.want, tt.reason)
			}
		})
	}
}

func TestBlockException(t *testing.T) {
	tests := []struct {
		name string
		l    layer
		want place
	}{
		{"user", layer{}, placeKnown},
		{"managed", layer{managed: true}, placeKnown},
		{"shared project", layer{project: true}, placeNever},
		{"local outside a repository", layer{project: true, local: true, s: claudecode.Settings{LocalPlace: claudecode.PlaceOutsideRepository}}, placeNever},
		{"local inside a repository", layer{project: true, local: true, s: claudecode.Settings{LocalPlace: claudecode.PlaceInRepository}}, placePending},
		{"local with an unknown root", layer{project: true, local: true, s: claudecode.Settings{LocalPlace: claudecode.PlaceUnknown}}, placePending},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := blockException(tt.l); got.place != tt.want {
				t.Errorf("blockException = %+v, want %d", got, tt.want)
			}
		})
	}
}
