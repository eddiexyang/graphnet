package tunnel

import "sync"

// owned counts, by interface index, the devices this process has open, so
// that the Agent's own sockets never take one of them as their interface.
var owned = struct {
	sync.Mutex
	indexes map[int]int
}{indexes: map[int]int{}}

// holdInterface records an open device's interface index until release.
func holdInterface(index int) (release func()) {
	owned.Lock()
	owned.indexes[index]++
	owned.Unlock()
	return sync.OnceFunc(func() {
		owned.Lock()
		defer owned.Unlock()
		if owned.indexes[index]--; owned.indexes[index] <= 0 {
			delete(owned.indexes, index)
		}
	})
}

// OwnedInterface reports whether index is the interface of a device this
// process has open.
func OwnedInterface(index int) bool {
	owned.Lock()
	defer owned.Unlock()
	return owned.indexes[index] > 0
}
