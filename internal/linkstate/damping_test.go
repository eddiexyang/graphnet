package linkstate

import (
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
)

// configured lists the edges the damping tests configure.
var configured = map[model.ID]map[model.ID]bool{"n": {"e": true, "f": true, "g": true}}

func TestEdgeDamping(t *testing.T) {
	const network, edge = model.ID("n"), model.ID("e")
	up := map[model.ID]map[model.ID]bool{network: {edge: true}}
	down := map[model.ID]map[model.ID]bool{}
	d := NewEdgeDamper(nil)
	now := time.Unix(1000, 0)
	reported := func(raw map[model.ID]map[model.ID]bool) bool {
		return d.Filter(raw, configured, nil, now)[network][edge]
	}
	step := func(by time.Duration) { now = now.Add(by) }

	// The first up after start is not held.
	if !reported(up) {
		t.Fatal("first up after start was held")
	}
	// After a failure the edge must stay up for 30s.
	reported(down)
	step(dampGrace)
	if reported(up) {
		t.Fatal("edge reported up right after a failure")
	}
	if held := d.Held(now); len(held) != 1 || held[0].Failures != 1 || held[0].RemainingMS != dampHold.Milliseconds() {
		t.Fatalf("held = %+v", held)
	}
	step(dampHold - time.Millisecond)
	if reported(up) {
		t.Fatal("edge released before its hold")
	}
	step(time.Millisecond)
	if !reported(up) || len(d.Held(now)) != 0 {
		t.Fatal("edge not released after its hold")
	}

	// Failing during a hold doubles it, up to the cap.
	want := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, dampMax, dampMax}
	reported(down)
	for i, hold := range want {
		step(dampGrace)
		reported(up)
		if got := d.edges[dampKey{network, edge}].hold; got != hold {
			t.Fatalf("failure %d: hold = %v, want %v", i+2, got, hold)
		}
		step(time.Second)
		reported(down) // fails again while held
	}

	// A released edge that stays up for dampStable forgets its failures.
	step(time.Second)
	reported(up)
	step(dampMax)
	if !reported(up) {
		t.Fatal("edge not released after the maximum hold")
	}
	step(dampStable)
	reported(up)
	reported(down)
	step(dampGrace)
	reported(up)
	if got := d.edges[dampKey{network, edge}].hold; got != dampHold {
		t.Fatalf("hold after a stable period = %v, want %v", got, dampHold)
	}

	// Edges are independent, and an edge that never came up keeps no state.
	other := map[model.ID]map[model.ID]bool{network: {edge: true, "f": true}}
	if !d.Filter(other, configured, nil, now)[network]["f"] {
		t.Fatal("another edge's first up was held")
	}
	d.Filter(map[model.ID]map[model.ID]bool{network: {"g": false}}, configured, nil, now)
	if d.edges[dampKey{network, "g"}] != nil {
		t.Fatal("state kept for an edge that never came up")
	}
}

// An outage shorter than dampGrace, such as a Link replaced by another on a
// different transport, withdraws the edge only while it lasts.
func TestEdgeDampingGrace(t *testing.T) {
	const network, edge = model.ID("n"), model.ID("e")
	up := map[model.ID]map[model.ID]bool{network: {edge: true}}
	down := map[model.ID]map[model.ID]bool{}
	d := NewEdgeDamper(nil)
	now := time.Unix(1000, 0)
	reported := func(raw map[model.ID]map[model.ID]bool) bool {
		return d.Filter(raw, configured, nil, now)[network][edge]
	}
	step := func(by time.Duration) { now = now.Add(by) }

	reported(up)
	for range 5 {
		if reported(down) {
			t.Fatal("edge still reported while down")
		}
		step(time.Second)
		if reported(down) {
			t.Fatal("edge reported during the grace period")
		}
		step(time.Second)
		if !reported(up) {
			t.Fatal("edge held after recovering within the grace period")
		}
		step(time.Second)
	}
	if e := d.edges[dampKey{network, edge}]; e == nil || e.failures != 0 || len(d.Held(now)) != 0 {
		t.Fatalf("brief outages counted: %+v", e)
	}

	// An outage of exactly dampGrace is a failure, even if no sample
	// fell inside it.
	reported(down)
	step(dampGrace)
	if reported(up) {
		t.Fatal("edge reported up right after an outage of dampGrace")
	}
	if held := d.Held(now); len(held) != 1 || held[0].Failures != 1 {
		t.Fatalf("held = %+v", held)
	}

	// A brief outage while held neither counts nor shortens the hold.
	step(10 * time.Second)
	reported(down)
	step(time.Second)
	if reported(up) {
		t.Fatal("held edge released by a brief outage")
	}
	if held := d.Held(now); len(held) != 1 || held[0].Failures != 1 || held[0].RemainingMS != dampHold.Milliseconds() {
		t.Fatalf("held = %+v", held)
	}
	step(dampHold)
	if !reported(up) {
		t.Fatal("edge not released after its hold")
	}

	// A down edge in its grace period keeps its state.
	reported(down)
	if d.edges[dampKey{network, edge}] == nil {
		t.Fatal("state dropped during the grace period")
	}
}

// An edge the configuration drops and takes back is not held: being
// disabled is no failure, however long it lasts.
func TestEdgeDampingForgetsDisabledEdges(t *testing.T) {
	const network, edge = model.ID("n"), model.ID("e")
	up := map[model.ID]map[model.ID]bool{network: {edge: true}}
	d := NewEdgeDamper(nil)
	now := time.Unix(1000, 0)
	if !d.Filter(up, configured, nil, now)[network][edge] {
		t.Fatal("first up after start was held")
	}
	// Disabled: no healthy Link and not configured, for longer than the grace.
	without := map[model.ID]map[model.ID]bool{network: {"f": true}}
	for range 3 {
		now = now.Add(dampGrace)
		d.Filter(nil, without, nil, now)
	}
	if !d.Filter(up, configured, nil, now.Add(time.Second))[network][edge] {
		t.Fatalf("re-enabled edge held: %+v", d.Held(now))
	}
	// A failure before the edge was disabled is forgotten as well.
	d.Filter(nil, configured, nil, now)
	now = now.Add(dampGrace)
	if d.Filter(up, configured, nil, now)[network][edge] {
		t.Fatal("edge reported up right after a failure")
	}
	d.Filter(nil, without, nil, now)
	if !d.Filter(up, configured, nil, now)[network][edge] {
		t.Fatal("re-enabled edge kept the hold of a failure before it was disabled")
	}
}

func TestHoldFor(t *testing.T) {
	for failures, want := range map[int]time.Duration{0: dampHold, 1: dampHold, 2: time.Minute, 3: 2 * time.Minute, 4: 4 * time.Minute, 5: dampMax, 60: dampMax} {
		if got := holdFor(failures); got != want {
			t.Fatalf("holdFor(%d) = %v, want %v", failures, got, want)
		}
	}
}
