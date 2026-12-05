package agentcontrolsync

import (
	"errors"

	"github.com/eddiexyang/graphnet/internal/model"
)

// runtimeDefaults gives a test Runtime the answers of a runtime without live
// routes, link state, counters or health.
type runtimeDefaults struct{}

func (runtimeDefaults) ApplyRoutes(model.RouteUpdate) error {
	return errors.New("runtime does not support live routes")
}
func (runtimeDefaults) LocalRouting() bool                      { return false }
func (runtimeDefaults) Report() []model.LinkStatus              { return nil }
func (runtimeDefaults) LinkStateReport() *model.LinkStateReport { return nil }
func (runtimeDefaults) Counters() map[string]uint64             { return nil }
func (runtimeDefaults) Events(uint64) []model.AgentEvent        { return nil }
func (runtimeDefaults) Health() error                           { return nil }
