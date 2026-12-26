package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
	bolt "go.etcd.io/bbolt"
)

var ErrConflict = errors.New("configuration revision conflict")
var bucket = []byte("graphnet")

// previousBucket held the state before the rename; Open moves it.
var previousBucket = []byte("graphwan")
var stateKey = []byte("state")

type Store struct {
	db        *bolt.DB
	committer atomic.Pointer[committer]
}

func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	s := &Store{db: db}
	err = db.Update(func(tx *bolt.Tx) error {
		if err := renameBucket(tx, previousBucket, bucket); err != nil {
			return err
		}
		b, err := tx.CreateBucketIfNotExists(bucket)
		if err != nil {
			return err
		}
		if b.Get(stateKey) != nil {
			return nil
		}
		raw, err := json.Marshal(model.EmptyState())
		if err != nil {
			return err
		}
		return b.Put(stateKey, raw)
	})
	if err == nil {
		_, err = s.Read()
	}
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("open state: %w", err)
	}
	if n := s.storedRouteGateways(); n > 0 {
		slog.Warn("the stored configuration has advertised subnets in gateway mode route, which GraphNet no longer has: they are off, and the next change stores them so", "subnets", n)
	}
	return s, nil
}

// storedRouteGateways counts the advertised subnets the stored state has in
// the former route mode, which reading it makes off.
func (s *Store) storedRouteGateways() int {
	n := 0
	s.db.View(func(tx *bolt.Tx) error {
		var state model.State
		if b := tx.Bucket(bucket); b != nil && json.Unmarshal(b.Get(stateKey), &state) == nil {
			n = state.RetireRouteGateways()
		}
		return nil
	})
	return n
}
func (s *Store) Close() error { return s.db.Close() }

func read(tx *bolt.Tx) (model.State, error) {
	var state model.State
	b := tx.Bucket(bucket)
	if b == nil {
		return state, errors.New("missing state bucket")
	}
	raw := b.Get(stateKey)
	if raw == nil {
		return state, errors.New("missing state record")
	}
	if err := json.Unmarshal(raw, &state); err != nil {
		return state, err
	}
	if err := migrate(&state, raw); err != nil {
		return state, err
	}
	// A state stored before indexes indexes its Nodes the same way on every
	// read until an update stores them.
	if err := assignIndexes(&state); err != nil {
		return state, err
	}
	if err := state.Validate(); err != nil {
		return state, err
	}
	return state, nil
}
func (s *Store) Read() (model.State, error) {
	var state model.State
	err := s.db.View(func(tx *bolt.Tx) error { var err error; state, err = read(tx); return err })
	return state, err
}

// Update serializes edits and commits state and revision atomically. The callback
// must not call Store methods. Failed validation/callback/commit leaves old state.
func (s *Store) Update(expected uint64, change func(*model.State) error) (model.State, error) {
	return s.UpdateWithRecords(expected, func(state *model.State, _ *Records) error { return change(state) })
}

// UpdateWithRecords atomically commits configuration and related security records.
func (s *Store) UpdateWithRecords(expected uint64, change func(*model.State, *Records) error) (model.State, error) {
	var result model.State
	var command Command
	err := s.db.View(func(tx *bolt.Tx) error {
		state, err := read(tx)
		if err != nil {
			return err
		}
		if state.Revision != expected {
			return ErrConflict
		}
		if expected == math.MaxUint64 {
			return errors.New("revision exhausted")
		}
		command = Command{Expected: version(tx), Records: make(map[string]*[]byte)}
		if err := change(&state, &Records{tx: tx, pending: command.Records}); err != nil {
			return err
		}
		state.Revision = expected + 1
		if err := assignIndexes(&state); err != nil {
			return err
		}
		if err := state.Validate(); err != nil {
			return err
		}
		command.State = &state
		result = state.Clone()
		return nil
	})
	if err != nil {
		return model.State{}, err
	}
	if err := s.commit(command); err != nil {
		return model.State{}, err
	}
	return result, nil
}

// renameBucket moves the keys of from into a new bucket to, unless to exists.
func renameBucket(tx *bolt.Tx, from, to []byte) error {
	old := tx.Bucket(from)
	if old == nil || tx.Bucket(to) != nil {
		return nil
	}
	b, err := tx.CreateBucket(to)
	if err != nil {
		return err
	}
	if err := old.ForEach(func(k, v []byte) error {
		if v == nil {
			return errors.New("nested bucket in state")
		}
		return b.Put(k, v)
	}); err != nil {
		return err
	}
	return tx.DeleteBucket(from)
}
