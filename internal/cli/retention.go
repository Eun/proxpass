package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"proxpass/internal/db"
	"proxpass/internal/proxmox"

	ucli "github.com/urfave/cli/v3"
)

const flagGuestRetention = "guest-retention"

// guestRetentionFlag is the --guest-retention flag of the commands that run a
// discovery pass (discover, instance add), spelled like the one on `serve'.
func guestRetentionFlag() ucli.Flag {
	return &ucli.DurationFlag{
		Name: flagGuestRetention,
		Usage: "how long a stopped or absent guest keeps its access grants " +
			"before this pass deletes it; 0 deletes at once. Defaults to " +
			"the value `serve' runs with",
		Sources: ucli.EnvVars("PROXPASS_GUEST_RETENTION"),
	}
}

// guestRetention returns the retention a discovery pass started from the CLI
// uses. An explicit --guest-retention (or PROXPASS_GUEST_RETENTION) wins;
// otherwise the value `serve' stored, so a manual pass prunes exactly as the
// background loop does; otherwise the built-in default.
func guestRetention(ctx context.Context, deps *Deps, cmd *ucli.Command) (time.Duration, error) {
	if cmd.IsSet(flagGuestRetention) {
		d := cmd.Duration(flagGuestRetention)
		if d < 0 {
			return 0, fmt.Errorf("--%s must not be negative", flagGuestRetention)
		}
		return d, nil
	}
	stored, err := deps.Repo.GetSetting(ctx, db.SettingGuestRetention)
	if err != nil {
		return 0, fmt.Errorf("reading the guest retention: %w", err)
	}
	stored = strings.TrimSpace(stored)
	if stored == "" {
		return proxmox.DefaultGuestRetention, nil
	}
	d, err := time.ParseDuration(stored)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("stored guest retention %q is not a valid duration", stored)
	}
	return d, nil
}
