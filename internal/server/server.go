// Package server assembles nidhogg-server: it migrates Postgres, builds the
// data, service and api Layers, and puts their routes on mjolnir's router.
// cmd/nidhogg-server runs it for real; the system tests run it in-process.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/dfryer1193/mjolnir/health"
	"github.com/dfryer1193/mjolnir/router"
	"github.com/dfryer1193/mjolnir/utils/db"

	"github.com/worldtree-industries/nidhogg/api"
	"github.com/worldtree-industries/nidhogg/data"
	"github.com/worldtree-industries/nidhogg/models"
	"github.com/worldtree-industries/nidhogg/service"
)

// Config is everything nidhogg-server runs on.
type Config struct {
	// Pool is the Postgres pool. New migrates its schema.
	Pool *db.Pool
	// Sealer encrypts what is stored, under the Root Keys.
	Sealer service.Sealer
	// Kubernetes reviews callers' tokens and writes the Syncs' Kubernetes
	// Secrets.
	Kubernetes models.Kubernetes
	// Clock is the server's time source.
	Clock models.Clock
	// Logger receives the server's logs, including access lines.
	Logger *slog.Logger
	// Service is how the business logic behaves. It must name an Admin.
	Service service.Config
	// ReconcileInterval is how often the background work runs: Rotation,
	// Signing Key rotation and Syncs. Zero means
	// service.DefaultReconcileInterval.
	ReconcileInterval time.Duration
	// ReconcileFinished, if set, is called after each round of background
	// work, so the system tests can await it instead of sleeping.
	ReconcileFinished func()
}

// errNoAdmins means nobody could manage the server.
var errNoAdmins = errors.New("no Admin is configured: nobody could manage Secrets")

// New migrates the database, moves everything sealed to the active Root Key,
// and returns nidhogg-server's router, ready to serve. It also starts the
// background work, which runs until ctx is done.
func New(ctx context.Context, cfg Config) (*router.Router, error) {
	if len(cfg.Service.Admins) == 0 {
		return nil, errNoAdmins
	}

	store := data.NewStore(cfg.Pool)
	if err := store.Migrate(ctx); err != nil {
		return nil, fmt.Errorf("migrate: %w", err)
	}

	svc := service.New(service.Deps{
		Store:      store,
		Sealer:     cfg.Sealer,
		Kubernetes: cfg.Kubernetes,
		Clock:      cfg.Clock,
		Logger:     cfg.Logger,
		Config:     cfg.Service,
	})
	// This also proves the Root Keys open what is stored, before serving.
	if err := svc.Rewrap(ctx); err != nil {
		return nil, fmt.Errorf("move sealed values to the active Root Key: %w", err)
	}

	r, err := router.New(router.Config{
		Health: health.Config{
			Started: health.AlwaysStarted,
			Ready:   svc.Ready,
		},
		AccessLogger: cfg.Logger,
	})
	if err != nil {
		return nil, fmt.Errorf("build router: %w", err)
	}
	api.Routes(r, svc, cfg.Logger)

	interval := cfg.ReconcileInterval
	if interval <= 0 {
		interval = service.DefaultReconcileInterval
	}
	go svc.Run(ctx, interval, cfg.ReconcileFinished)

	return r, nil
}
