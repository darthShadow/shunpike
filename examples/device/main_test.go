package main

import (
	"bytes"
	"errors"
	"flag"
	"io"
	"slices"
	"strings"
	"testing"
)

const testSecret = "secret-token-value"

func testEnv(key string) string {
	if key == tokenEnv {
		return testSecret
	}
	return ""
}

// TestParseOptionsKeepsTheTokenOutOfUsage requires that the environment's dev
// token never reaches the usage text, which --help and every usage error print
// with each flag's default, and that the environment still supplies the token.
func TestParseOptionsKeepsTheTokenOutOfUsage(t *testing.T) {
	for _, args := range [][]string{{"-h"}, {"--no-such-flag"}} {
		var usage bytes.Buffer
		if _, _, err := parseOptions(args, testEnv, &usage); err == nil {
			t.Fatalf("parseOptions(%v) succeeded, want the help or usage error", args)
		}
		if usage.Len() == 0 {
			t.Fatalf("parseOptions(%v) printed no usage", args)
		}
		if strings.Contains(usage.String(), testSecret) {
			t.Errorf("the usage text of %v prints the dev token from the environment:\n%s", args, usage.String())
		}
	}
	if _, _, err := parseOptions([]string{"-h"}, testEnv, io.Discard); !errors.Is(err, flag.ErrHelp) {
		t.Errorf("-h = %v, want flag.ErrHelp", err)
	}

	o, cmds, err := parseOptions(nil, testEnv, io.Discard)
	if err != nil || o.token != testSecret || !slices.Equal(cmds, []string{"fetch"}) {
		t.Errorf("no flags = token %q, commands %v, %v; want the environment's token and fetch", o.token, cmds, err)
	}
	o, cmds, err = parseOptions([]string{"--token", "flag-token", "withdraw", "wait"}, testEnv, io.Discard)
	if err != nil || o.token != "flag-token" || !slices.Equal(cmds, []string{"withdraw", "wait"}) {
		t.Errorf("flags and commands = token %q, commands %v, %v; want the flag's token and both commands", o.token, cmds, err)
	}
}
