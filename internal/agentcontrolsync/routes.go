package agentcontrolsync

import (
	"encoding/json"
	"errors"

	"github.com/eddiexyang/graphnet/internal/model"
)

func (c *Cache) saveRoutes(update model.RouteUpdate) error {
	raw, err := json.Marshal(update)
	if err != nil {
		return err
	}
	if len(raw) > maxSnapshotBytes {
		return errors.New("route update too large")
	}
	c.mu.Lock()
	snapshot, err := c.snapshotFromLocked(c.applied)
	if err == nil && snapshot == nil {
		err = errors.New("missing applied configuration")
	}
	if err == nil {
		_, err = update.Apply(*snapshot)
	}
	if err != nil {
		c.mu.Unlock()
		return err
	}
	c.routes = raw
	id := c.reg.AgentID
	c.mu.Unlock()
	c.disk.put(id, keyRoutes, raw)
	return nil
}

func (r *Reconciler) applyRoutes(update model.RouteUpdate) error {
	if err := r.runtime.ApplyRoutes(update); err != nil {
		return err
	}
	r.mu.Lock()
	r.routingHash = update.Hash()
	r.mu.Unlock()
	return nil
}

func (r *Reconciler) AcceptRoutes(update model.RouteUpdate) error {
	if r.runtime.LocalRouting() {
		return nil // Routes converge from link-state advertisements instead.
	}
	r.applyMu.Lock()
	defer r.applyMu.Unlock()
	r.mu.Lock()
	// Routes for a restored disk snapshot wait for the controller's own snapshot.
	current := r.running && r.applied == update.Revision && r.restored == nil
	r.mu.Unlock()
	if !current {
		return nil
	} // A queued update cannot overwrite another configuration.
	if err := r.cache.saveRoutes(update); err != nil {
		return err
	}
	return r.applyRoutes(update)
}
