package app

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"enterprise-control-plane/internal/httpserver"
	"enterprise-control-plane/internal/modules/audit"
	"enterprise-control-plane/internal/modules/auth"
	"enterprise-control-plane/internal/modules/permissions"
	"enterprise-control-plane/internal/modules/subscriptions"
	"enterprise-control-plane/internal/modules/users"
)

type App struct {
	httpServer *http.Server
}

func New() *App {
	dataDir := filepath.Join(".", "data")
	_ = os.MkdirAll(dataDir, 0o755)

	userService := users.NewService(filepath.Join(dataDir, "users.json"))
	authService := auth.NewService(userService)
	permissionService := permissions.NewService(filepath.Join(dataDir, "permissions.json"))
	subscriptionService := subscriptions.NewService(filepath.Join(dataDir, "subscriptions.json"))
	auditService := audit.NewService(filepath.Join(dataDir, "audit_logs.json"))

	handler := httpserver.New(authService, userService, permissionService, subscriptionService, auditService)

	return &App{
		httpServer: &http.Server{
			Addr:              "0.0.0.0:9090",
			Handler:           handler,
			ReadHeaderTimeout: 5 * time.Second,
		},
	}
}

func (a *App) Run(ctx context.Context) error {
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
	return a.httpServer.Shutdown(ctx)
}
