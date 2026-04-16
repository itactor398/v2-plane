package config

import "sync"

type Manager struct {
	mu   sync.RWMutex
	path string
	cfg  Config
}

func NewManager(path string, cfg Config) *Manager {
	return &Manager{
		path: path,
		cfg:  cfg,
	}
}

func (m *Manager) Current() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg
}

func (m *Manager) Save(cfg Config) error {
	if err := Save(m.path, cfg); err != nil {
		return err
	}
	m.mu.Lock()
	m.cfg = cfg
	m.mu.Unlock()
	return nil
}
