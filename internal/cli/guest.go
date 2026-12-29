package cli

import (
	"context"
	"encoding/json"
	"fmt"

	"proxpass/internal/models"

	ucli "github.com/urfave/cli/v3"
)

// argsGuestTarget is the ArgsUsage of the commands that take one guest.
const argsGuestTarget = "<identifier>[@<instance>]"

// guestConfirm clears needs_review on the guest named by the first argument.
func guestConfirm(ctx context.Context, deps *Deps, cmd *ucli.Command) error {
	if cmd.NArg() != 1 {
		return fmt.Errorf("usage: guest confirm " + argsGuestTarget)
	}
	guests, err := deps.Repo.ListGuests(ctx)
	if err != nil {
		return err
	}
	instances, err := deps.Repo.ListProxmoxInstances(ctx)
	if err != nil {
		return err
	}
	instName, identifier := ParseGuestTarget(cmd.Args().First(), InstanceLookup(instances))
	guest, inst, err := ResolveGuestAndInstance(identifier, instName, guests, instances)
	if err != nil {
		return err
	}
	if err := deps.Repo.ConfirmGuest(ctx, guest.ID); err != nil {
		return err
	}
	fmt.Fprintf(deps.Out, "Confirmed %s%d (%s) on %s.\n",
		guest.Type, guest.ProxmoxID, guest.Name, inst.Name)
	return nil
}

func guestCmd(deps *Deps) *ucli.Command { //nolint:gocognit // CLI command tree
	return &ucli.Command{
		Name:   "guest",
		Usage:  "Manage and connect to guests",
		Action: unknownSubcmdAction,
		Commands: []*ucli.Command{
			{
				Name:  cmdLs,
				Usage: "List discovered guests",
				Flags: []ucli.Flag{
					&ucli.StringFlag{Name: flagFormat, Value: formatPlain, Usage: usageFormat},
				},
				Action: func(ctx context.Context, cmd *ucli.Command) error {
					guests, err := deps.Repo.ListGuests(ctx)
					if err != nil {
						return err
					}
					if cmd.String(flagFormat) == formatJSON {
						return json.NewEncoder(deps.Out).Encode(guests)
					}
					if len(guests) == 0 {
						fmt.Fprintln(deps.Out, "No guests discovered.")
						return nil
					}
					fmt.Fprintf(deps.Out, "%-6s %-6s %-24s %-10s %s\n",
						"TYPE", "VMID", "NAME", "STATUS", "INSTANCE")
					instances, _ := deps.Repo.ListProxmoxInstances(ctx)
					instMap := make(map[int64]string)
					for _, i := range instances {
						instMap[i.ID] = i.Name
					}
					for _, g := range guests {
						instName := instMap[g.InstanceID]
						if instName == "" {
							instName = fmt.Sprintf("(id:%d)", g.InstanceID)
						}
						fmt.Fprintf(deps.Out, "%-6s %-6d %-24s %-10s %s\n",
							g.Type, g.ProxmoxID, g.Name, g.Status, instName)
					}
					return nil
				},
			},
			{
				Name:      cmdConnect,
				Usage:     "Connect to a guest console",
				ArgsUsage: argsGuestTarget,
				Action: func(ctx context.Context, cmd *ucli.Command) error {
					if cmd.NArg() < 1 {
						return fmt.Errorf(
							"usage: guest connect <identifier>[@<instance>]\n\n" +
								"identifier can be a VMID (e.g. 100), type+VMID (e.g. ct100), or name (e.g. webserver).\n" +
								"if multiple guests match, qualify it with the instance (e.g. ct101@rome)",
						)
					}
					target := cmd.Args().First()

					guests, err := deps.Repo.ListGuests(ctx)
					if err != nil {
						return err
					}

					instances, err := deps.Repo.ListProxmoxInstances(ctx)
					if err != nil {
						return err
					}

					// Parsed against the known instances: the "@" suffix
					// is only an instance if one really has that name.
					instName, identifier := ParseGuestTarget(
						target, InstanceLookup(instances))

					guest, inst, err := ResolveGuestAndInstance(identifier, instName, guests, instances)
					if err != nil {
						return err
					}

					deps.ConnectRequest = &ConnectRequest{
						Guest:    guest,
						Instance: inst,
					}
					return nil
				},
			},
			{
				Name:      "confirm",
				Usage:     "Confirm a guest that needs review, so it becomes connectable",
				ArgsUsage: argsGuestTarget,
				Action:    func(ctx context.Context, cmd *ucli.Command) error { return guestConfirm(ctx, deps, cmd) },
			},
			{
				Name:      cmdInspect,
				Usage:     "Show details for one or more guests",
				ArgsUsage: "<identifier> [<identifier> ...]",
				Flags: []ucli.Flag{
					&ucli.StringFlag{Name: flagFormat, Value: formatPlain, Usage: usageFormat},
				},
				Action: func(ctx context.Context, cmd *ucli.Command) error {
					if cmd.NArg() == 0 {
						return fmt.Errorf("usage: guest inspect <identifier> [<identifier> ...]")
					}
					allGuests, err := deps.Repo.ListGuests(ctx)
					if err != nil {
						return err
					}
					instances, _ := deps.Repo.ListProxmoxInstances(ctx)
					instMap := make(map[int64]string, len(instances))
					for _, inst := range instances {
						instMap[inst.ID] = inst.Name
					}
					var found []*models.Guest
					for _, ident := range cmd.Args().Slice() {
						instName, id := ParseGuestTarget(
							ident, InstanceLookup(instances))
						g, _, resolveErr := ResolveGuestAndInstance(id, instName, allGuests, instances)
						if resolveErr != nil {
							return resolveErr
						}
						found = append(found, g)
					}
					if cmd.String(flagFormat) == formatJSON {
						return json.NewEncoder(deps.Out).Encode(found)
					}
					for i, g := range found {
						if i > 0 {
							fmt.Fprintln(deps.Out)
						}
						instName := instMap[g.InstanceID]
						if instName == "" {
							instName = fmt.Sprintf("(id:%d)", g.InstanceID)
						}
						fmt.Fprintf(deps.Out, "Name:       %s\n", g.Name)
						fmt.Fprintf(deps.Out, "Type:       %s\n", g.Type)
						fmt.Fprintf(deps.Out, "VMID:       %d\n", g.ProxmoxID)
						fmt.Fprintf(deps.Out, "Status:     %s\n", g.Status)
						fmt.Fprintf(deps.Out, "Instance:   %s\n", instName)
					}
					return nil
				},
			},
		},
	}
}
