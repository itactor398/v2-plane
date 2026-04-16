package storage

import "errors"

var ErrNotFound = errors.New("state not found")

type Store interface {
	Load(key string, target any) error
	Save(key string, value any) error
}
