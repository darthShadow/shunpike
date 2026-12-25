package main

import (
	"bytes"
	"errors"
	"flag"
	"io"
	"strings"
	"testing"
)

const testSecret = "secret-token-value"

func testEnv(key string) string {
	if key == devTokenEnv {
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
		if _, err := parseOptions(args, testEnv, &usage); err == nil {
			t.Fatalf("parseOptions(%v) succeeded, want the help or usage error", args)
		}
		if usage.Len() == 0 {
			t.Fatalf("parseOptions(%v) printed no usage", args)
		}
		if strings.Contains(usage.String(), testSecret) {
			t.Errorf("the usage text of %v prints the dev token from the environment:\n%s", args, usage.String())
		}
	}
	if _, err := parseOptions([]string{"-h"}, testEnv, io.Discard); !errors.Is(err, flag.ErrHelp) {
		t.Errorf("-h = %v, want flag.ErrHelp", err)
	}

	o, err := parseOptions(nil, testEnv, io.Discard)
	if err != nil || o.devToken != testSecret {
		t.Errorf("token with no flag = %q, %v, want the environment's", o.devToken, err)
	}
	o, err = parseOptions([]string{"--dev-token", "flag-token"}, testEnv, io.Discard)
	if err != nil || o.devToken != "flag-token" {
		t.Errorf("token with the flag = %q, %v, want the flag's", o.devToken, err)
	}
}
