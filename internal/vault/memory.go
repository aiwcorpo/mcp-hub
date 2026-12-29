package vault

import (
	"context"
	"sync"
)

// Memory is a Secrets that keeps values in a map, for tests of the packages
// that depend on the vault.
type Memory struct {
	mu   sync.Mutex
	data map[string]map[string]string
}

// NewMemory returns an empty Memory.
func NewMemory() *Memory { return &Memory{data: map[string]map[string]string{}} }

func (m *Memory) Put(_ context.Context, path string, data map[string]string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := make(map[string]string, len(data))
	for k, v := range data {
		cp[k] = v
	}
	m.data[path] = cp
	return nil
}

func (m *Memory) Get(_ context.Context, path string) (map[string]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.data[path]
	if !ok {
		return nil, ErrNotFound
	}
	cp := make(map[string]string, len(d))
	for k, v := range d {
		cp[k] = v
	}
	return cp, nil
}

func (m *Memory) Delete(_ context.Context, path string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, path)
	return nil
}

// Paths lists the stored paths, for assertions.
func (m *Memory) Paths() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.data))
	for p := range m.data {
		out = append(out, p)
	}
	return out
}

var _ Secrets = (*Memory)(nil)
