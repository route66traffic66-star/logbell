// Package lru is a small least-recently-used cache with a fixed capacity.
// It is not safe for concurrent use; callers hold their own lock.
package lru

import "container/list"

// Cache holds at most cap entries; putting a new entry into a full cache
// evicts the least recently used one and reports it, so the caller can
// drop whatever the entry stood for.
type Cache[K comparable, V any] struct {
	cap   int
	ll    list.List // front is most recently used
	items map[K]*list.Element
}

type entry[K comparable, V any] struct {
	key   K
	value V
}

// New returns a cache holding at most cap entries; a cap below 1 means 1.
func New[K comparable, V any](cap int) *Cache[K, V] {
	if cap < 1 {
		cap = 1
	}
	return &Cache[K, V]{
		cap:   cap,
		items: make(map[K]*list.Element),
	}
}

// Len is the number of entries held.
func (c *Cache[K, V]) Len() int { return len(c.items) }

// Get returns the value for key and marks it most recently used.
func (c *Cache[K, V]) Get(key K) (V, bool) {
	if el, ok := c.items[key]; ok {
		c.ll.MoveToFront(el)
		return el.Value.(*entry[K, V]).value, true
	}
	var zero V
	return zero, false
}

// Peek returns the value for key without changing the eviction order.
func (c *Cache[K, V]) Peek(key K) (V, bool) {
	if el, ok := c.items[key]; ok {
		return el.Value.(*entry[K, V]).value, true
	}
	var zero V
	return zero, false
}

// Put stores value under key as most recently used. When a new key pushes
// the cache past its capacity, the least recently used entry is evicted
// and returned. Updating an existing key evicts nothing.
func (c *Cache[K, V]) Put(key K, value V) (evictedKey K, evictedVal V, evicted bool) {
	if el, ok := c.items[key]; ok {
		el.Value.(*entry[K, V]).value = value
		c.ll.MoveToFront(el)
		return evictedKey, evictedVal, false
	}
	if len(c.items) >= c.cap {
		if back := c.ll.Back(); back != nil {
			c.ll.Remove(back)
			e := back.Value.(*entry[K, V])
			delete(c.items, e.key)
			evictedKey, evictedVal, evicted = e.key, e.value, true
		}
	}
	el := c.ll.PushFront(&entry[K, V]{key: key, value: value})
	c.items[key] = el
	return evictedKey, evictedVal, evicted
}

// Delete removes key, reporting whether it was there.
func (c *Cache[K, V]) Delete(key K) bool {
	el, ok := c.items[key]
	if !ok {
		return false
	}
	c.ll.Remove(el)
	delete(c.items, key)
	return true
}
