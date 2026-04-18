package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "github.com/lib/pq"
	_ "modernc.org/sqlite"

	"v2-plane/internal/config"
	"v2-plane/internal/httpserver"
	"v2-plane/internal/modules/audit"
	"v2-plane/internal/modules/auth"
	"v2-plane/internal/modules/nodes"
	"v2-plane/internal/modules/permissions"
	"v2-plane/internal/modules/subscriptions"
	"v2-plane/internal/modules/users"
	"v2-plane/internal/storage"
)

type App struct {
	httpServer *http.Server
	db         *sql.DB
	startupErr error
}

var bootstrapStateKeys = []string{
	"users",
	"permissions",
	"nodes",
	"subscriptions",
}

func New() *App {
	cfgPath := configPath()
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return &App{startupErr: err}
	}
	if err := validateStartupConfig(cfg); err != nil {
		return &App{startupErr: err}
	}
	cfgManager := config.NewManager(cfgPath, cfg)

	dataDir := filepath.Join(".", "data")
	_ = os.MkdirAll(dataDir, 0o755)

	fileStore := storage.NewFileStore(dataDir)
	stateStore, db, err := newStateStore(cfg, fileStore)
	if err != nil {
		return &App{startupErr: err}
	}

	userService := users.NewService(stateStore)
	permissionService := permissions.NewService(stateStore, cfg.Auth)
	nodeService := nodes.NewService(stateStore, cfg.Auth)
	authService, err := auth.NewService(cfg.Auth, stateStore, userService, permissionService)
	if err != nil {
		return &App{startupErr: err}
	}
	subscriptionService := subscriptions.NewService(stateStore, userService, nodeService, cfg.Auth)
	auditService, err := audit.NewServiceWithDB(db, cfg.Database.Driver, cfg.Audit, cfg.Auth.DemoDirectoryEnabled)
	if err != nil {
		return &App{startupErr: err}
	}

	handler := httpserver.New(cfgManager, authService, userService, permissionService, nodeService, subscriptionService, auditService)

	return &App{
		db: db,
		httpServer: &http.Server{
			Addr:              cfg.Server.Listen,
			Handler:           handler,
			ReadHeaderTimeout: 5 * time.Second,
		},
	}
}

func (a *App) Run(ctx context.Context) error {
	if a.startupErr != nil {
		return a.startupErr
	}

	go func() {
		<-ctx.Done()
		_ = a.httpServer.Shutdown(context.Background())
	}()

	err := a.httpServer.ListenAndServe()
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

func (a *App) Shutdown(ctx context.Context) error {
	var firstErr error
	if a.httpServer != nil {
		if err := a.httpServer.Shutdown(ctx); err != nil && err != http.ErrServerClosed {
			firstErr = err
		}
	}
	if a.db != nil {
		if err := a.db.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func newStateStore(cfg config.Config, fallback *storage.FileStore) (storage.Store, *sql.DB, error) {
	if !cfg.Database.Enabled {
		return fallback, nil, nil
	}

	driver := strings.ToLower(strings.TrimSpace(cfg.Database.Driver))
	if driver == "" {
		driver = "sqlite"
	}

	switch driver {
	case "sqlite", "sqlite3":
		return newSQLiteStateStore(cfg, fallback)
	case "postgres", "postgresql":
		return newPostgresStateStore(cfg, fallback)
	default:
		return nil, nil, fmt.Errorf("unsupported database driver: %s", cfg.Database.Driver)
	}
}

func newSQLiteStateStore(cfg config.Config, fallback *storage.FileStore) (storage.Store, *sql.DB, error) {
	path := strings.TrimSpace(cfg.Database.SQLitePath)
	if path == "" {
		path = "./data/control-plane.db"
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, nil, err
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, nil, err
	}

	sqliteStore, err := storage.NewSQLiteStore(ctx, db)
	if err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	if err := bootstrapStateStore(fallback, sqliteStore); err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	return sqliteStore, db, nil
}

func newPostgresStateStore(cfg config.Config, fallback *storage.FileStore) (storage.Store, *sql.DB, error) {
	db, err := sql.Open("postgres", postgresDSN(cfg.Database))
	if err != nil {
		return nil, nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, nil, err
	}

	pgStore, err := storage.NewPostgresStore(ctx, db)
	if err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	if err := bootstrapStateStore(fallback, pgStore); err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	return pgStore, db, nil
}

func bootstrapStateStore(src storage.Store, dst storage.Store) error {
	for _, key := range bootstrapStateKeys {
		var existing json.RawMessage
		err := dst.Load(key, &existing)
		switch err {
		case nil:
			continue
		case storage.ErrNotFound:
		default:
			return err
		}

		var payload json.RawMessage
		if err := src.Load(key, &payload); err != nil {
			if err == storage.ErrNotFound {
				continue
			}
			return err
		}
		if len(payload) == 0 {
			continue
		}
		if err := dst.Save(key, payload); err != nil {
			return err
		}
	}
	return nil
}

func postgresDSN(cfg config.DatabaseConfig) string {
	return fmt.Sprintf(
		"host=%s port=%d dbname=%s user=%s password=%s sslmode=%s",
		cfg.Host,
		cfg.Port,
		cfg.Database,
		cfg.Username,
		cfg.Password,
		cfg.SSLMode,
	)
}

func configPath() string {
	if path := strings.TrimSpace(os.Getenv("V2_PLANE_CONFIG")); path != "" {
		return path
	}
	return filepath.Join(".", "config", "control-plane.yaml")
}

func validateStartupConfig(cfg config.Config) error {
	if publicBaseURLLooksLocal(cfg.Server.PublicBaseURL) {
		return nil
	}
	if cfg.Auth.LocalAdminEnabled && strings.TrimSpace(cfg.Auth.LocalAdmin.Password) == "" && strings.TrimSpace(cfg.Auth.LocalAdmin.PasswordHash) == "" {
		return fmt.Errorf("refusing external deployment with implicit default local admin password; set auth.local_admin.password_hash or V2_PLANE_LOCAL_ADMIN_PASSWORD(_HASH), or disable local admin")
	}
	if cfg.Auth.DemoDirectoryEnabled {
		return fmt.Errorf("refusing external deployment with demo directory enabled")
	}
	return nil
}

func publicBaseURLLooksLocal(raw string) bool {
	if strings.TrimSpace(raw) == "" {
		return true
	}
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	host := strings.TrimSpace(parsed.Hostname())
	switch strings.ToLower(host) {
	case "", "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}
