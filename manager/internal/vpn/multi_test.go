package vpn

import (
	"context"
	"testing"

	"ikev2/manager/internal/store"
)

type stubGateway struct {
	applied  []string
	sessions []Session
}

func (s *stubGateway) Apply(_ context.Context, account store.Account) error {
	s.applied = append(s.applied, account.Name)
	return nil
}

func (s *stubGateway) Sessions(context.Context, bool) ([]Session, error) {
	return s.sessions, nil
}

func TestMultiGateway(t *testing.T) {
	ike := &stubGateway{sessions: []Session{{ID: "1", Protocol: "ikev2", Account: "alice"}}}
	pptp := &stubGateway{sessions: []Session{{ID: "ppp0", Protocol: "pptp", Account: "bob"}}}
	multi := &MultiGateway{Backends: []Gateway{ike, pptp}}

	if err := multi.Apply(context.Background(), store.Account{Name: "alice", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if len(ike.applied) != 1 || len(pptp.applied) != 1 {
		t.Fatalf("Apply did not fan out to all backends: ike=%v pptp=%v", ike.applied, pptp.applied)
	}
	sessions, err := multi.Sessions(context.Background(), false)
	if err != nil || len(sessions) != 2 {
		t.Fatalf("unexpected aggregated sessions: %+v, %v", sessions, err)
	}
}
