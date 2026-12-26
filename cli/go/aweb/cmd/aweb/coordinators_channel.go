package main

import (
	"context"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/spf13/cobra"
)

// A team's file may name several souls for its warm coordinators, and each has
// its own channel and its own warm agent (docs/coordinators.md, "Several
// souls"). A command acts for one of them: the caller's own, else the first.

const codeSoulUnknown = "soul_unknown"

// channel is the lines of one soul of a team's warm coordinators.
type channel struct {
	// souls is every soul that the organisation's file names, in its order,
	// and soul the one of this channel: "" with none, when there is one
	// channel for all.
	souls []string
	soul  string
	// other is soul when the agent named a channel that is not its own, else
	// "".
	other string
}

// has tells whether line is in the channel: its agent is of the channel's soul,
// or, in the first soul's, of a soul that the file does not name. So no line is
// in no channel, whichever client wrote it.
func (ch channel) has(line coordinatorLine) bool { return soulIn(ch.souls, line.Soul) == ch.soul }

// soulIn is the one of souls, as the organisation's file names them, that an
// agent acts for whose own record names its soul name: its own soul, else the
// first, or "" with none.
func soulIn(souls []string, name string) string {
	for _, soul := range souls {
		if isNameOf(name, soul) {
			return soul
		}
	}
	if len(souls) == 0 {
		return ""
	}
	return souls[0]
}

var notInAgentName = regexp.MustCompile(`[^a-z0-9-]`)

// isNameOf tells whether name, the soul of an agent's record and of its lines,
// is soul, as the organisation's file names it: <soul>, <repository>/<soul> or
// <package>/<soul>. The name is the soul's last name, and for a package's soul
// <package>--<soul> (the framework's packageSoulAgentName).
func isNameOf(name, soul string) bool {
	last := lastName(soul)
	from, packaged := strings.CutSuffix(name, "--"+last)
	if !packaged {
		return name == last
	}
	return last == soul || from == notInAgentName.ReplaceAllString(strings.TrimSuffix(soul, "/"+last), "-")
}

// lastName is soul with no repository and no package before it. The file names
// no two souls of a team with one last name.
func lastName(soul string) string { return soul[strings.LastIndex(soul, "/")+1:] }

// warmSouls is the souls that the file names for the warm coordinators of the
// team called name, in its order.
func (d *orgDefinition) warmSouls(name string) []string {
	for _, team := range d.Teams {
		if team.Name == name {
			return team.WarmCoordinators
		}
	}
	return nil
}

// channelIn is the channel that the command acts for, by the organisation's
// file definition.
func (c *coordinator) channelIn(definition *orgDefinition) (channel, error) {
	souls := definition.warmSouls(c.team)
	own := ""
	if c.record != nil {
		own = soulIn(souls, c.record.Agent)
	} else if len(souls) > 0 {
		own = souls[0]
	}
	if c.named == nil {
		return channel{souls: souls, soul: own}, nil
	}
	for _, soul := range souls {
		if *c.named != soul && *c.named != lastName(soul) {
			continue
		}
		ch := channel{souls: souls, soul: soul}
		if soul != own {
			ch.other = soul
		}
		return ch, nil
	}
	named := "none"
	if len(souls) > 0 {
		named = strings.Join(souls, ", ")
	}
	return channel{}, refuse(codeSoulUnknown, "the warm-coordinator of team %s in %s does not name the soul %q (it names %s)", c.team, filepath.Join(c.folder, orgDefinitionFile), *c.named, named)
}

// channel is channelIn by the organisation's file as it is now.
func (c *coordinator) channel(ctx context.Context) (channel, error) {
	definition, err := c.definition(ctx)
	if err != nil {
		return channel{}, err
	}
	return c.channelIn(definition)
}

// soulFlag is --soul of a command that may act for another soul of the list.
// A command that writes a line has none: an agent writes in its own channel.
type soulFlag struct{ name string }

func (f *soulFlag) add(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.name, "soul", "", "Another soul that the team's warm-coordinator names; without it yours, or the first of them")
}

// named is the soul that cmd was given, or nil.
func (f *soulFlag) named(cmd *cobra.Command) *string {
	if !cmd.Flags().Changed("soul") {
		return nil
	}
	return &f.name
}
