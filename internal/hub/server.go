package hub

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/meijia115/2027vpshub/internal/appstore"
	"github.com/meijia115/2027vpshub/internal/auth"
	"github.com/meijia115/2027vpshub/internal/backup"
	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/db"
	"github.com/meijia115/2027vpshub/internal/firewall"
	"github.com/meijia115/2027vpshub/internal/keepalive"
	"github.com/meijia115/2027vpshub/internal/nodemgr"
	"github.com/meijia115/2027vpshub/internal/sys"
	"github.com/meijia115/2027vpshub/internal/webmgr"
)

type pendingTOTPEntry struct {
	Secret    string
	ExpiresAt time.Time
}

type xrayCircuitAdapter struct {
	paths  config.Paths
	store  *db.Store
	runner sys.Runner
}

func (a xrayCircuitAdapter) SuspendProxyKeepPassthrough(ctx context.Context) error {
	return nodemgr.SuspendXrayForCircuitBreaker(ctx, a.paths, a.store, a.runner)
}

func (a xrayCircuitAdapter) RestoreFromSuspend(ctx context.Context) error {
	return nodemgr.RestoreXrayAfterCircuitBreaker(ctx, a.paths, a.store, a.runner)
}

func (s *Server) xrayCircuitCtrl() firewall.XrayCircuitController {
	return xrayCircuitAdapter{
		paths:  s.paths,
		store:  s.store,
		runner: s.runner,
	}
}

// Server serves the VPS Hub HTTPS control plane and API.
type Server struct {
	paths        config.Paths
	store        *db.Store
	authMgr      *auth.Manager
	runner       sys.Runner
	sse          *SSEBroker
	buildInfo    config.BuildInfo
	fwRollback   *firewall.RollbackManager
	keepaliveEng *keepalive.Engine

	pendingTOTPMu sync.Mutex
	pendingTOTP   map[int64]pendingTOTPEntry

	appJobsMu      sync.Mutex
	appJobs        map[string]bool
	certJobsMu     sync.Mutex
	certJobs       map[string]bool
	kaJobsMu       sync.Mutex
	kaJobs         map[string]bool
	backupMu       sync.Mutex
	backupRunning  bool
	manifestMu     sync.RWMutex
	cachedManifest *appstore.DepsManifest
}

// NewServer constructs a Server instance ready to handle requests or serve over HTTPS.
func NewServer(paths config.Paths, store *db.Store, buildInfo config.BuildInfo) *Server {
	runner := sys.ExecRunner{}
	sse := NewSSEBroker()
	return &Server{
		paths:        paths,
		store:        store,
		authMgr:      auth.NewManager(store),
		runner:       runner,
		sse:          sse,
		buildInfo:    buildInfo,
		fwRollback:   firewall.NewRollbackManager(store, runner),
		keepaliveEng: keepalive.NewEngine(paths, store, sse.Publish),
		pendingTOTP:  make(map[int64]pendingTOTPEntry),
		appJobs:      make(map[string]bool),
		certJobs:     make(map[string]bool),
		kaJobs:       make(map[string]bool),
	}
}

func (s *Server) tryBeginKeepaliveJob(key string) bool {
	s.kaJobsMu.Lock()
	defer s.kaJobsMu.Unlock()
	if s.kaJobs[key] {
		return false
	}
	s.kaJobs[key] = true
	return true
}

func (s *Server) endKeepaliveJob(key string) {
	s.kaJobsMu.Lock()
	delete(s.kaJobs, key)
	s.kaJobsMu.Unlock()
}

func (s *Server) tryBeginBackupJob() bool {
	s.backupMu.Lock()
	defer s.backupMu.Unlock()
	if s.backupRunning {
		return false
	}
	s.backupRunning = true
	return true
}

func (s *Server) endBackupJob() {
	s.backupMu.Lock()
	s.backupRunning = false
	s.backupMu.Unlock()
}

func (s *Server) tryBeginCertJob(key string) bool {
	s.certJobsMu.Lock()
	defer s.certJobsMu.Unlock()
	if s.certJobs[key] {
		return false
	}
	s.certJobs[key] = true
	return true
}

func (s *Server) endCertJob(key string) {
	s.certJobsMu.Lock()
	delete(s.certJobs, key)
	s.certJobsMu.Unlock()
}

func (s *Server) tryBeginInstallJob(slug string) bool {
	s.appJobsMu.Lock()
	defer s.appJobsMu.Unlock()
	if s.appJobs[slug] {
		return false
	}
	s.appJobs[slug] = true
	return true
}

func (s *Server) endInstallJob(slug string) {
	s.appJobsMu.Lock()
	delete(s.appJobs, slug)
	s.appJobsMu.Unlock()
}

func (s *Server) cacheManifest(m *appstore.DepsManifest) {
	s.manifestMu.Lock()
	s.cachedManifest = m
	s.manifestMu.Unlock()
}

func (s *Server) getCachedManifest() *appstore.DepsManifest {
	s.manifestMu.RLock()
	defer s.manifestMu.RUnlock()
	return s.cachedManifest
}

// Handler builds the full HTTP handler chain (useful for integration tests with httptest).
func (s *Server) Handler() http.Handler {
	return s.buildMux()
}

func (s *Server) getEntryPath() string {
	val, err := s.store.GetSettingOrDefault(config.SettingPanelEntryPath, "")
	if err != nil {
		return ""
	}
	return val
}

// Run starts the HTTPS server and blocks until ctx is cancelled.
func (s *Server) Run(ctx context.Context) error {
	port, err := s.store.GetSettingOrDefault(config.SettingPanelPort, "")
	if err != nil || port == "" {
		return errors.New("panel_port is not initialized; run `vps-hub init` first")
	}
	entry := s.getEntryPath()
	if entry == "" {
		return errors.New("panel_entry_path is not initialized; run `vps-hub init` first")
	}

	migratedStr, _ := s.store.GetSettingOrDefault(config.SettingPanelMigrated443, "false")
	listenHost := "0.0.0.0"
	if migratedStr == "true" || migratedStr == "1" {
		// Once migrated behind local Caddy :443, bind loopback only.
		listenHost = "127.0.0.1"
	}
	addr := fmt.Sprintf("%s:%s", listenHost, port)

	cert, err := tls.LoadX509KeyPair(s.paths.PanelCertPath, s.paths.PanelKeyPath)
	if err != nil {
		return fmt.Errorf("load panel TLS keypair (%s, %s): %w", s.paths.PanelCertPath, s.paths.PanelKeyPath, err)
	}

	httpServer := &http.Server{
		Addr:              addr,
		Handler:           s.buildMux(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
		},
	}

	syncCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	if rbErr := s.fwRollback.RecoverPendingSnapshots(syncCtx); rbErr != nil {
		log.Printf("warning: failed to recover pending firewall snapshots on startup: %v", rbErr)
	}
	if sys.CommandExists("iptables") {
		if fwErr := firewall.ApplyChains(syncCtx, s.store, s.runner); fwErr != nil {
			log.Printf("warning: failed to sync firewall chains on startup: %v", fwErr)
		}
	}
	if patched, daeErr := nodemgr.EnsureDaeConfigUpToDate(syncCtx, s.paths, s.store, s.runner); daeErr != nil {
		log.Printf("warning: failed to hot-patch legacy dae config on startup: %v", daeErr)
	} else if patched {
		log.Printf("info: hot-patched legacy dae config with vps-hub direct rule and reloaded dae")
	}
	cancel()

	webmgr.StartCertScheduler(ctx, s.paths, s.store, s.runner, s.sse.Publish)
	nodemgr.StartDaeProbeScheduler(ctx, s.store)
	firewall.StartTrafficMonitorWithController(ctx, s.store, s.runner, s.keepaliveEng, s.xrayCircuitCtrl())
	s.keepaliveEng.StartScheduler(ctx)
	backup.StartBackupScheduler(ctx, s.paths, s.store, s.runner, s.sse.Publish, s.buildInfo.Version)

	errCh := make(chan error, 1)
	go func() {
		log.Printf("VPS Hub listening on https://%s/%s/", addr, entry)
		if serveErr := httpServer.ListenAndServeTLS("", ""); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return httpServer.Shutdown(shutCtx)
	case serveErr := <-errCh:
		return serveErr
	}
}
