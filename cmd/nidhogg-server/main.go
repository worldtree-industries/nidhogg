// Command nidhogg-server is an HTTP server, a Deployable. It holds Secrets
// in Postgres (DATABASE_URL), encrypted under Root Keys it is given at
// startup, rotates them, writes them to Kubernetes Secrets, and issues
// Service Tokens. It refuses to start without a Root Key and an Admin (see
// server.ConfigFromEnv), or outside Kubernetes. It serves mjolnir's probes
// (/livez, /readyz and /startupz) and drains gracefully on SIGTERM.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"time"

	"github.com/dfryer1193/mjolnir/router"
	"github.com/dfryer1193/mjolnir/utils/db"
	"github.com/dfryer1193/mjolnir/utils/log"

	"github.com/worldtree-industries/nidhogg/internal/clock"
	"github.com/worldtree-industries/nidhogg/internal/server"
)

// defaultPort is the port nidhogg-server listens on when PORT isn't set.
const defaultPort = "8080"

// drainBudget is the whole shutdown budget: half with readiness at 503, half
// for Shutdown. Keep it under the orchestrator's termination grace period.
const drainBudget = 10 * time.Second

func main() {
	lg := log.GetLogger("nidhogg-server")
	if err := run(context.Background(), lg); err != nil {
		lg.Error("Server failed", "error", err)
		os.Exit(1)
	}
	lg.Info("Server stopped")
}

func run(ctx context.Context, lg *slog.Logger) error {
	// The settings are read first, so a missing Root Key is reported before
	// anything is connected to.
	cfg, err := server.ConfigFromEnv(os.Getenv)
	if err != nil {
		return err
	}

	pool, err := db.Connect(ctx, os.Getenv("DATABASE_URL"), db.DefaultConfig())
	if err != nil {
		return fmt.Errorf("connect to Postgres: %w", err)
	}
	defer pool.Close()

	cfg.Pool = pool
	cfg.Clock = clock.Real()
	cfg.Logger = lg

	// The background work stops when the server has drained.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	r, err := server.New(ctx, cfg)
	if err != nil {
		return err
	}

	addr := net.JoinHostPort("", port())
	lg.InfoContext(ctx, "Server starting", "addr", addr)

	return r.Run(router.NewServer(addr, r), drainBudget)
}

// port is the port to listen on: PORT if set, otherwise defaultPort.
func port() string {
	if p := os.Getenv("PORT"); p != "" {
		return p
	}
	return defaultPort
}
