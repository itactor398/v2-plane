package audit

import (
	"sync"
	"time"

	"v2-plane/internal/storage"
)

type Log struct {
	Time      string
	EventType string
	Result    string
	Message   string
}

type Service struct {
	mu    sync.RWMutex
	store storage.Store
	logs  []Log
}

func NewService(store storage.Store) *Service {
	s := &Service{
		store: store,
		logs: []Log{
			{Time: time.Now().Format("2006-01-02 15:04:05"), EventType: "auth.login", Result: "success", Message: "ldap login success"},
			{Time: time.Now().Format("2006-01-02 15:04:05"), EventType: "permission.rule.create", Result: "success", Message: "permission rule created"},
			{Time: time.Now().Format("2006-01-02 15:04:05"), EventType: "user.archive", Result: "success", Message: "user archived"},
		},
	}
	_ = s.load()
	return s
}

func (s *Service) List() []Log {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Log, len(s.logs))
	copy(out, s.logs)
	return out
}

func (s *Service) Append(eventType, result, message string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.logs = append([]Log{{
		Time:      time.Now().Format("2006-01-02 15:04:05"),
		EventType: eventType,
		Result:    result,
		Message:   message,
	}}, s.logs...)
	_ = s.saveLocked()
}

func (s *Service) load() error {
	if s.store == nil {
		return nil
	}
	err := s.store.Load("audit_logs", &s.logs)
	if err == storage.ErrNotFound {
		return nil
	}
	return err
}

func (s *Service) saveLocked() error {
	if s.store == nil {
		return nil
	}
	return s.store.Save("audit_logs", s.logs)
}
