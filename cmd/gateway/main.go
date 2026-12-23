package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	webui "ai-infra-gateway"
	"ai-infra-gateway/internal/api"
	"ai-infra-gateway/internal/approval"
	"ai-infra-gateway/internal/config"
	"ai-infra-gateway/internal/crypto"
	"ai-infra-gateway/internal/db"
	"ai-infra-gateway/internal/service"
)

func main() {
	cfgPath := flag.String("config", "", "Optional YAML config path")
	flag.Parse()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("[FATAL] load config: %v", err)
	}

	gdb, err := db.Open(cfg)
	if err != nil {
		log.Fatalf("[FATAL] open db (%s): %v", cfg.DBDriver, err)
	}
	log.Printf("[DB] Connected using driver=%s", cfg.DBDriver)

	// Load an existing master key first; ONLY generate a new key after confirming the DB
	// is reachable and holds zero encrypted records across every secret-bearing table.
	masterKey, keySource, found, err := crypto.LoadExistingMasterKey(cfg.MasterKey, cfg.MasterKeyFile)
	if err != nil {
		log.Fatalf("[FATAL] master key: %v", err)
	}
	if !found {
		legacyKey := filepath.Join(cfg.DataDir, "master.key")
		if cfg.MasterKeyFile != "" && filepath.Clean(legacyKey) != filepath.Clean(cfg.MasterKeyFile) {
			if _, legErr := os.Stat(legacyKey); legErr == nil {
				log.Fatalf("[FATAL] Refusing to generate a new master key at %s because a legacy key exists at %s. Move it to %s or set GATEWAY_MASTER_KEY_FILE=%s before starting.", cfg.MasterKeyFile, legacyKey, cfg.MasterKeyFile, legacyKey)
			}
		}
		countEncrypted := func(model any, where string) int64 {
			var n int64
			if cErr := gdb.Model(model).Where(where).Count(&n).Error; cErr != nil {
				log.Fatalf("[FATAL] Failed to verify existing encrypted records before generating master key: %v", cErr)
			}
			return n
		}
		sshEnc := countEncrypted(&db.SSHHost{}, "secret_enc != ''")
		mysqlEnc := countEncrypted(&db.MySQLInstance{}, "secret_enc != ''")
		polEnc := countEncrypted(&db.Policy{}, "provisioned_secret_enc != ''")
		setEnc := countEncrypted(&db.SystemSetting{}, "value_enc != ''")
		clEnc := countEncrypted(&db.PendingMySQLCleanup{}, "secret_enc != ''")
		if sshEnc+mysqlEnc+polEnc+setEnc+clEnc > 0 {
			log.Fatalf("[FATAL] Database already contains encrypted secrets (%d ssh, %d mysql, %d policies, %d settings, %d cleanups). Refusing to generate a new master key; restore your original key via GATEWAY_MASTER_KEY or GATEWAY_MASTER_KEY_FILE.", sshEnc, mysqlEnc, polEnc, setEnc, clEnc)
		}
		masterKey, keySource, err = crypto.GenerateAndSaveMasterKey(cfg.MasterKeyFile)
		if err != nil {
			log.Fatalf("[FATAL] generate master key: %v", err)
		}
		log.Printf("[SECURITY] Generated new Master Key and saved to %s (0600). Back it up safely outside the database!", keySource)
	} else {
		log.Printf("[SECURITY] Loaded Master Key from %s", keySource)
	}

	cipher, err := crypto.NewCipher(masterKey)
	if err != nil {
		log.Fatalf("[FATAL] init cipher: %v", err)
	}

	var jwtSecret []byte
	if cfg.JWTSecret != "" {
		jwtSecret = []byte(cfg.JWTSecret)
	} else {
		jwtSecret = crypto.DeriveSubKey(masterKey, "admin-jwt-v1")
	}

	pwFile := filepath.Join(cfg.DataDir, "initial-admin-password.txt")
	wrotePwFile := false
	created, adminUser, err := db.SeedDefaultAdminWithHook(gdb, cfg.AdminUsername, cfg.AdminPassword, func(user, genPass string) error {
		content := fmt.Sprintf("username: %s\npassword: %s\n", user, genPass)
		if wErr := crypto.WriteFileExclusive0600(pwFile, []byte(content)); wErr != nil {
			return fmt.Errorf("write %s: %w", pwFile, wErr)
		}
		wrotePwFile = true
		return nil
	})
	if err != nil {
		log.Fatalf("[FATAL] seed admin (transaction rolled back; fix permissions or set ADMIN_PASSWORD env var): %v", err)
	}
	if created {
		if wrotePwFile {
			log.Printf("========================================================")
			log.Printf("[AUTH] Initial admin created (username=%s). One-time password saved to %s (mode 0600).", adminUser, pwFile)
			log.Printf("[AUTH] Read the file, log in, change the password immediately, and delete the file.")
			log.Printf("========================================================")
		} else {
			log.Printf("[AUTH] Initial admin created -> username: %s (using configured ADMIN_PASSWORD)", adminUser)
		}
	}

	appSvc := approval.NewService(gdb, cipher, cfg.ApprovalTTLMinutes)
	gwSvc := service.NewGateway(gdb, cipher, appSvc)

	webFS, err := webui.DistFS()
	if err != nil {
		log.Printf("[WARN] embedded web/dist unavailable: %v", err)
	}

	srv := api.NewServer(gdb, cipher, jwtSecret, appSvc, gwSvc, webFS)
	srv.SetAuthOptions(cfg.TrustedProxies, time.Duration(cfg.JWTTTLHours)*time.Hour)
	httpSrv := &http.Server{
		Addr:         fmt.Sprintf(":%d", cfg.Port),
		Handler:      srv.Router(),
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 90 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	go func() {
		log.Printf("[SERVER] AI Infra Gateway listening on http://localhost:%d (Console: /, MCP: /mcp)", cfg.Port)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[FATAL] listen: %v", err)
		}
	}()

	syncCtx, stopSync := context.WithCancel(context.Background())
	syncDone := make(chan struct{})
	go func() { defer close(syncDone); srv.RunDatabaseSync(syncCtx) }()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	stopSync()
	log.Println("[SERVER] Shutting down...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
	<-syncDone
}
