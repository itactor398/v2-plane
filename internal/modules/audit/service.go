package audit

import (
	"os"
	"path/filepath"
	"time"

	"enterprise-control-plane/internal/storage"
)

type Log struct {
	Time      string
	EventType string
	Result    string
	Message   string
}

type Service struct {
	filePath string
	logs     []Log
}

func NewService(filePath string) *Service {
	s := &Service{
		filePath: filePath,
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
	out := make([]Log, len(s.logs))
	copy(out, s.logs)
	return out
}

func (s *Service) Append(eventType, result, message string) {
	s.logs = append([]Log{{
		Time:      time.Now().Format("2006-01-02 15:04:05"),
		EventType: eventType,
		Result:    result,
		Message:   message,
	}}, s.logs...)
	_ = s.save()
}

func (s *Service) load() error {
	return storage.Load(s.filePath, &s.logs)
}

func (s *Service) save() error {
	if s.filePath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.filePath), 0o755); err != nil {
		return err
	}
	return storage.Save(s.filePath, s.logs)
}
