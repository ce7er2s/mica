package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/ce7er2s/mica/internal/auth"
	"github.com/ce7er2s/mica/internal/mcpapi"
	"github.com/ce7er2s/mica/internal/session"
	"github.com/ce7er2s/mica/internal/targets"
)

func main() {
	if os.Getenv(auth.AskpassEnv) == "1" {
		os.Exit(auth.AskpassMain(os.Args))
	}
	var (
		configPath = flag.String("config", "", "path to ssh config (default ~/.ssh/config)")
		runtimeDir = flag.String("runtime-dir", "", "directory for control sockets")
		ttl        = flag.Duration("ttl", 600*time.Second, "session idle TTL")
		maxOutput  = flag.Int("max-output", 1<<20, "per-stream output limit in bytes")
	)
	flag.Parse()

	configFile := *configPath
	explicitConfig := configFile != ""
	if !explicitConfig {
		configFile = targets.DefaultConfigPath()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	log.SetOutput(os.Stderr)
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("mica-mcp: ")

	catalog := targets.NewCatalog(configFile, explicitConfig)
	manager, err := session.NewManager(ctx, session.ManagerConfig{
		SSHConfigPath:  configFile,
		ExplicitConfig: explicitConfig,
		RuntimeDir:     *runtimeDir,
		IdleTTL:        *ttl,
		MaxOutputBytes: *maxOutput,
	})
	if err != nil {
		log.Printf("init session manager: %v", err)
		os.Exit(1)
	}
	defer manager.CloseAll()

	server := mcpapi.New(catalog, manager)
	if err := server.Run(ctx, &mcp.StdioTransport{}); err != nil {
		log.Printf("server stopped: %v", err)
		os.Exit(1)
	}
}
