package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"
)

type Config struct {
	Tailnet           string
	OAuthClientID     string
	OAuthClientSecret string
	Hostname          string
	CheckInterval     time.Duration
	ExpiryThreshold   time.Duration
	AuthKeyExpiry     time.Duration
	Tags              []string
	StateFile         string
}

var cfg Config

func main() {
	rootCmd := &cobra.Command{
		Use:   "ts-reenrollerd",
		Short: "Tailscale auth key rotation daemon",
		RunE:  run,
	}

	f := rootCmd.Flags()
	f.StringVar(&cfg.Tailnet, "tailnet", "", "tailscale tailnet name")
	f.StringVar(&cfg.OAuthClientID, "oauth-client-id", "", "OAuth client ID")
	f.StringVar(&cfg.OAuthClientSecret, "oauth-client-secret", "", "OAuth client secret")
	f.StringVar(&cfg.Hostname, "hostname", "", "hostname for tailscale up")
	f.DurationVar(&cfg.CheckInterval, "check-interval", 6*time.Hour, "how often to check key expiry")
	f.DurationVar(&cfg.ExpiryThreshold, "expiry-threshold", 168*time.Hour, "rotate if key expires within this window")
	f.DurationVar(&cfg.AuthKeyExpiry, "auth-key-expiry", 2160*time.Hour, "how long new auth keys should be valid")
	f.StringSliceVar(&cfg.Tags, "tags", nil, "device tags (e.g. tag:server)")
	f.StringVar(&cfg.StateFile, "state-file", "/var/lib/ts-reenrollerd/state.json", "path to state file")

	rootCmd.MarkFlagRequired("tailnet")
	rootCmd.MarkFlagRequired("oauth-client-id")
	rootCmd.MarkFlagRequired("oauth-client-secret")
	rootCmd.MarkFlagRequired("hostname")
	rootCmd.MarkFlagRequired("tags")

	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

func run(cmd *cobra.Command, args []string) error {
	slog.Info("starting ts-reenrollerd",
		"tailnet", cfg.Tailnet,
		"hostname", cfg.Hostname,
		"check_interval", cfg.CheckInterval,
		"expiry_threshold", cfg.ExpiryThreshold,
	)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()

	client := NewTSClient(cfg.Tailnet, cfg.OAuthClientID, cfg.OAuthClientSecret, cfg.Tags, cfg.AuthKeyExpiry)
	state := NewStateManager(cfg.StateFile)

	if err := checkAndRotate(ctx, client, state); err != nil {
		return fmt.Errorf("initial enrollment check failed: %w", err)
	}

	ticker := time.NewTicker(cfg.CheckInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			slog.Info("received shutdown signal, exiting")
			return nil
		case <-ticker.C:
			if err := checkAndRotate(ctx, client, state); err != nil {
				slog.Error("check/rotate failed, will retry next interval", "error", err)
			}
		}
	}
}

func checkAndRotate(ctx context.Context, client *TSClient, stateMgr *StateManager) error {
	st, err := stateMgr.Load()
	if err != nil {
		return fmt.Errorf("loading state: %w", err)
	}

	if st.KeyID == "" {
		slog.Info("no existing state found, performing initial enrollment")
		return enroll(ctx, client, stateMgr)
	}

	key, err := client.GetKey(ctx, st.KeyID)
	if err != nil {
		slog.Warn("failed to get current key, re-enrolling", "key_id", st.KeyID, "error", err)
		return enroll(ctx, client, stateMgr)
	}

	if key.Invalid {
		slog.Warn("current key is invalid, re-enrolling", "key_id", st.KeyID)
		return enroll(ctx, client, stateMgr)
	}

	remaining := time.Until(key.Expires)
	if remaining < cfg.ExpiryThreshold {
		slog.Warn("key nearing expiry, rotating",
			"key_id", st.KeyID,
			"expires_in", remaining.Round(time.Minute),
			"threshold", cfg.ExpiryThreshold,
		)
		return rotate(ctx, client, stateMgr, st.KeyID)
	}

	slog.Info("key healthy",
		"key_id", st.KeyID,
		"expires_in", remaining.Round(time.Minute),
	)
	return nil
}

func enroll(ctx context.Context, client *TSClient, stateMgr *StateManager) error {
	newKey, err := client.CreateAuthKey(ctx)
	if err != nil {
		return fmt.Errorf("creating auth key: %w", err)
	}
	slog.Info("created new auth key", "key_id", newKey.ID, "expires", newKey.Expires)

	if err := TailscaleUp(ctx, newKey.Key, cfg.Hostname, cfg.Tags); err != nil {
		return fmt.Errorf("tailscale up: %w", err)
	}

	if err := stateMgr.Save(newKey.ID); err != nil {
		slog.Error("failed to save state (enrollment succeeded)", "error", err)
	}

	slog.Info("enrollment successful", "key_id", newKey.ID)
	return nil
}

func rotate(ctx context.Context, client *TSClient, stateMgr *StateManager, oldKeyID string) error {
	if err := enroll(ctx, client, stateMgr); err != nil {
		return err
	}

	if err := client.DeleteKey(ctx, oldKeyID); err != nil {
		slog.Warn("failed to delete old key (will expire naturally)", "key_id", oldKeyID, "error", err)
	} else {
		slog.Info("deleted old key", "key_id", oldKeyID)
	}

	return nil
}
