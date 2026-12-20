package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/ce7er2s/mica/internal/auth"
	"github.com/ce7er2s/mica/internal/mcpapi"
	"github.com/ce7er2s/mica/internal/session"
	"github.com/ce7er2s/mica/internal/targets"
	"github.com/ce7er2s/mica/internal/version"
)

func main() {
	if os.Getenv(auth.AskpassEnv) == "1" {
		os.Exit(auth.AskpassMain(os.Args))
	}
	var (
		configPath     = flag.String("config", "", "path to ssh config (default ~/.ssh/config)")
		authConfigPath = flag.String("auth-config", "", "path to auth config (default ~/.remote_mcp/auth-config.yaml; env MICA_AUTH_CONFIG)")
		runtimeDir     = flag.String("runtime-dir", "", "directory for control sockets")
		ttl            = flag.Duration("ttl", 600*time.Second, "session idle TTL")
		maxOutput      = flag.Int("max-output", 1<<20, "per-stream output limit in bytes")
		showVersion    = flag.Bool("version", false, "print version information and exit")
	)
	flag.Parse()
	if *showVersion {
		fmt.Fprint(os.Stdout, version.Format())
		return
	}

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
	authRegistry, err := buildAuthRegistry(*authConfigPath)
	if err != nil {
		log.Printf("init auth config: %v", err)
		os.Exit(1)
	}
	manager, err := session.NewManager(ctx, session.ManagerConfig{
		SSHConfigPath:  configFile,
		ExplicitConfig: explicitConfig,
		RuntimeDir:     *runtimeDir,
		IdleTTL:        *ttl,
		MaxOutputBytes: *maxOutput,
		AuthRegistry:   authRegistry,
		AuthRegistryLoader: func(context.Context) (*auth.Registry, error) {
			return buildAuthRegistry(*authConfigPath)
		},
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

// buildAuthRegistry is the composition root for credentials. It loads the
// runtime auth config selected by -auth-config, MICA_AUTH_CONFIG, or the
// default path, and falls back to the built-in env-based default chain when no
// config file exists.
func buildAuthRegistry(authConfigFlag string) (*auth.Registry, error) {
	home, _ := os.UserHomeDir()
	env := auth.ConfigEnv{
		HomeDir:    home,
		Getenv:     os.Getenv,
		HTTPClient: &http.Client{Timeout: 5 * time.Second},
	}
	if authConfigFlag != "" {
		return auth.LoadRegistryFromFile(authConfigFlag, env)
	}
	if envPath := strings.TrimSpace(os.Getenv("MICA_AUTH_CONFIG")); envPath != "" {
		return auth.LoadRegistryFromFile(envPath, env)
	}
	if defaultPath := auth.DefaultConfigPath(home); defaultPath != "" {
		if _, statErr := os.Stat(defaultPath); statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				return auth.DefaultRegistry(env)
			}
			return nil, statErr
		}
		return auth.LoadRegistryFromFile(defaultPath, env)
	}
	return auth.DefaultRegistry(env)
}
