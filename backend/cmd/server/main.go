// Command server is the Threat Intelligence Platform backend: REST API,
// SSE live updates, and the connector scheduler.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"tip/backend/internal/api"
	"tip/backend/internal/cache"
	"tip/backend/internal/config"
	"tip/backend/internal/connectors/attack"
	"tip/backend/internal/connectors/epss"
	"tip/backend/internal/connectors/kev"
	"tip/backend/internal/connectors/nvd"
	"tip/backend/internal/connectors/otx"
	"tip/backend/internal/events"
	"tip/backend/internal/scheduler"
	"tip/backend/internal/store"
)

func main() {
	if err := run(); err != nil {
		slog.Error("server: fatal", "err", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	log := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: cfg.LogLevel}))
	slog.SetDefault(log)

	rootCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// --- dependencies ---
	st, err := store.New(rootCtx, cfg.Postgres.DSN(), log)
	if err != nil {
		return err
	}
	defer st.Close()

	if err := st.Migrate(rootCtx); err != nil {
		return err
	}
	log.Info("server: schema ready")

	c, err := cache.New(rootCtx, cfg.Redis)
	if err != nil {
		return err
	}
	defer c.Close()
	log.Info("server: connected to redis", "addr", cfg.Redis.Addr)

	hub := events.New(log)

	// --- connectors + scheduler ---
	sched := scheduler.New(st, c, hub, cfg, log,
		kev.New(),
		epss.New(),
		attack.New(),
		nvd.New(cfg.NVDAPIKey),
		otx.New(cfg.OTXAPIKey),
	)
	sched.Start(rootCtx)
	defer sched.Stop()

	// --- http server ---
	srv := &http.Server{
		Addr:         cfg.HTTPAddr,
		Handler:      api.New(st, c, hub, sched, cfg, log).Handler(),
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 0, // SSE streams stay open
		IdleTimeout:  2 * time.Minute,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Info("server: listening", "addr", cfg.HTTPAddr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		return err
	case <-rootCtx.Done():
		log.Info("server: shutting down...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}
