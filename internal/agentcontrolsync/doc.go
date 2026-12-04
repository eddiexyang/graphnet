// Package agentcontrolsync keeps an Agent, or a client built on one, in sync
// with the controller: it registers and caches the Agent's identity, receives
// snapshots and routes and applies them to the Agent's Runtime, and reports
// the Agent's state.
package agentcontrolsync
