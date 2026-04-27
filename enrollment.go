package main

import (
	"context"
	"fmt"
	"log/slog"
	"os/exec"
	"strings"
)

func TailscaleUp(ctx context.Context, authKey, hostname string, tags []string) error {
	args := []string{
		"up",
		"--force-reauth",
		"--authkey=" + authKey,
		"--hostname=" + hostname,
		"--advertise-tags=" + strings.Join(tags, ","),
		"--ssh",
	}

	slog.Info("running tailscale up", "hostname", hostname)

	cmd := exec.CommandContext(ctx, "tailscale", args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("tailscale up failed: %w\noutput: %s", err, string(output))
	}

	return nil
}
