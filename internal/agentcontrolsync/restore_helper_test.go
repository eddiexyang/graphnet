package agentcontrolsync

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/eddiexyang/graphnet/internal/model"
)

// restoreCached applies the cached desired snapshot, or the last applied one if
// it fails, as test setup. Production startup uses RestoreFallback.
func (r *Reconciler) restoreCached(ctx context.Context) error {
	r.applyMu.Lock()
	defer r.applyMu.Unlock()
	desired, applied, err := r.cache.Snapshots()
	if err != nil {
		return err
	}
	if desired == nil {
		return nil
	}
	if err = r.runtime.Apply(ctx, desired.Clone()); err == nil {
		if err := r.cache.MarkApplied(*desired); err != nil {
			return err
		}
		r.status(desired.Revision, nil)
		return r.restoreCachedRoutes(desired.Revision)
	}
	failure := &ApplyError{Err: err}
	if applied != nil && applied.Revision != desired.Revision {
		if err := r.runtime.Apply(ctx, applied.Clone()); err != nil {
			return errors.Join(failure, fmt.Errorf("restore prior configuration: %w", err))
		}
		r.status(applied.Revision, failure)
		return r.restoreCachedRoutes(applied.Revision)
	}
	r.failure(failure)
	return failure
}

func (r *Reconciler) restoreCachedRoutes(revision uint64) error {
	r.cache.mu.Lock()
	raw := bytes.Clone(r.cache.routes)
	r.cache.mu.Unlock()
	if raw == nil {
		return nil
	}
	var update model.RouteUpdate
	if err := json.Unmarshal(raw, &update); err != nil {
		return err
	}
	if update.Revision == 0 || update.Revision != revision {
		return nil
	}
	return r.applyRoutes(update)
}
