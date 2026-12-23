package vpn

import (
	"context"
	"errors"

	"ikev2/manager/internal/store"
)

// MultiGateway fans out account changes to all active protocol backends and
// aggregates their live sessions into a single protocol-agnostic view.
type MultiGateway struct {
	Backends []Gateway
}

func (m *MultiGateway) Apply(ctx context.Context, account store.Account) error {
	var errs []error
	for _, backend := range m.Backends {
		if backend == nil {
			continue
		}
		if err := backend.Apply(ctx, account); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (m *MultiGateway) Sessions(ctx context.Context, includeTraffic bool) ([]Session, error) {
	var all []Session
	var errs []error
	for _, backend := range m.Backends {
		if backend == nil {
			continue
		}
		items, err := backend.Sessions(ctx, includeTraffic)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		all = append(all, items...)
	}
	if len(errs) > 0 && len(all) == 0 {
		return nil, errors.Join(errs...)
	}
	return all, errors.Join(errs...)
}
