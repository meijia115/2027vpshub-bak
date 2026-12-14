package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/meijia115/2027vpshub/internal/cli"
	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/crypto"
	"github.com/meijia115/2027vpshub/internal/db"
	"github.com/meijia115/2027vpshub/internal/hub"
)

var (
	version   = "dev"
	commit    = "none"
	buildDate = "unknown"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "vps-hub error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	paths := config.DefaultPaths()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if len(args) == 0 {
		return runServe(ctx, paths)
	}

	switch args[0] {
	case "serve":
		return runServe(ctx, paths)
	case "init":
		fs := flag.NewFlagSet("init", flag.ContinueOnError)
		user := fs.String("user", "admin", "initial admin username")
		forceCold := fs.Bool("force-coldstart", false, "overwrite cold-start xray/caddy configs")
		forceCert := fs.Bool("force-cert", false, "regenerate self-signed panel certificate")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return cli.RunInit(ctx, paths, cli.InitOptions{
			Username:       *user,
			ForceColdStart: *forceCold,
			ForceCert:      *forceCert,
		})
	case "info":
		fs := flag.NewFlagSet("info", flag.ContinueOnError)
		jsonOut := fs.Bool("json", false, "output JSON")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return cli.RunInfo(ctx, paths, *jsonOut)
	case "reset-pwd":
		fs := flag.NewFlagSet("reset-pwd", flag.ContinueOnError)
		pwd := fs.String("password", "", "new password (auto-generated if empty)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return cli.RunResetPassword(paths, *pwd)
	case "reset-2fa":
		return cli.RunReset2FA(paths)
	case "firewall-reset":
		return cli.RunFirewallReset(ctx, paths)
	case "restore":
		fs := flag.NewFlagSet("restore", flag.ContinueOnError)
		filePath := fs.String("file", "", "path to encrypted .enc backup archive")
		passphrase := fs.String("passphrase", "", "backup encryption passphrase (prompted securely if empty)")
		restorePG := fs.Bool("restore-pg", false, "also run pg_restore --clean --if-exists on external PostgreSQL")
		autoYes := fs.Bool("yes", false, "skip interactive confirmation prompt")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return cli.RunRestore(ctx, paths, *filePath, *passphrase, *restorePG, *autoYes)
	case "version", "--version", "-v":
		fmt.Printf("vps-hub %s (commit=%s, built=%s)\n", version, commit, buildDate)
		return nil
	case "help", "--help", "-h":
		printUsage()
		return nil
	default:
		printUsage()
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func runServe(ctx context.Context, paths config.Paths) error {
	if _, err := os.Stat(paths.MasterKeyPath); errors.Is(err, os.ErrNotExist) {
		return errors.New("master.key not found; run `vps-hub init` first")
	}
	masterKey, err := crypto.LoadOrCreateMasterKey(paths.MasterKeyPath)
	if err != nil {
		return err
	}
	store, err := db.Open(paths.DBPath, masterKey)
	if err != nil {
		return err
	}
	defer store.Close()

	srv := hub.NewServer(paths, store, config.BuildInfo{
		Version:   version,
		Commit:    commit,
		BuildDate: buildDate,
	})
	return srv.Run(ctx)
}

func printUsage() {
	fmt.Println(`VPS Hub - Single-binary VPS Control Plane

Usage:
  vps-hub [command]

Commands:
  serve            Start HTTPS control plane daemon (default)
  init             Idempotent cold-start setup (keys, DB, random port/entry, certs, base configs)
  info             Show panel entry URL, 2FA state, and systemd service statuses
  reset-pwd        Reset primary administrator password and clear sessions/lockouts
  reset-2fa        Disable TOTP two-factor authentication for primary administrator
  firewall-reset   Emergency reset iptables/ip6tables keeping SSH and panel port open
  restore --file   Restore from an encrypted .enc backup archive offline
  version          Print build version metadata`)
}
