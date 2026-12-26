package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/darthShadow/shunpike/device"
)

const (
	// routeID names the route the example opens for its two resources.
	routeID = "example"
	// directWait is how long a speed test lets the direct path come up before it
	// starts.
	directWait = 20 * time.Second
)

// meta is the JSON body of the host's /meta.
type meta struct {
	Name         string `json:"name"`
	StreamPath   string `json:"stream_path"`
	StreamBytes  int64  `json:"stream_bytes"`
	StreamSHA256 string `json:"stream_sha256"`
}

// fetchLine is the output of the fetch command. Direct says the bytes arrived
// over the direct path; when they did not, DirectError says why the direct path
// was not used and the bytes came over the device's regular HTTPS stack.
type fetchLine struct {
	Cmd         string `json:"cmd"`
	OK          bool   `json:"ok"`
	Direct      bool   `json:"direct"`
	Bytes       int64  `json:"bytes"`
	SHA256      string `json:"sha256"`
	DirectError string `json:"direct_error,omitempty"`
	Error       string `json:"error,omitempty"`
}

// fetch reads the host's resources, directly when the device package carries the
// route and over the regular stack otherwise, and prints the result.
func (c *client) fetch(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, c.o.timeout)
	defer cancel()
	line := fetchLine{Cmd: "fetch"}
	// The direct attempt gets half the time, so a path that stalls still leaves the
	// regular stack time to answer.
	dctx, dcancel := context.WithTimeout(ctx, c.o.timeout/2)
	n, sum, err := c.fetchDirect(dctx)
	dcancel()
	line.Direct = err == nil
	if err != nil {
		line.DirectError = err.Error()
		n, sum, err = c.fetchRegular(ctx)
	}
	if err != nil {
		line.Error = err.Error()
		_ = c.out.Encode(line)
		return false
	}
	line.OK, line.Bytes, line.SHA256 = true, n, sum
	_ = c.out.Encode(line)
	return true
}

// fetchDirect reads the resources through a route of the device package, and
// refuses a result that the engine did not confirm as direct.
func (c *client) fetchDirect(ctx context.Context) (n int64, sum string, err error) {
	// AwaitPath registers demand, so an engine that stopped for lack of it starts
	// again, and waits while a direct path can still be found. Waiting on Status
	// alone asks for nothing, and no path comes while the engine is off.
	if err := c.dev.AwaitPath(ctx); err != nil {
		return 0, "", fmt.Errorf("wait for the direct path: %w", err)
	}
	if a := c.dev.Advise(ctx); !a.Direct {
		return 0, "", fmt.Errorf("the advice is regular: %s", a.Reason)
	}
	staged, err := c.dev.StageRoute(ctx, device.Route{
		ID:        routeID,
		Wait:      true,
		Resources: []device.Resource{{Path: "/meta"}, {Path: "/stream"}},
	})
	if err != nil {
		var oe *device.OpenError
		if errors.As(err, &oe) {
			c.dev.CloseRoute(oe.Ref)
		}
		return 0, "", fmt.Errorf("stage route: %w", err)
	}
	if err := staged.Activate(); err != nil {
		staged.Discard()
		return 0, "", fmt.Errorf("activate route: %w", err)
	}
	defer c.dev.CloseRoute(staged.Ref())
	urls := staged.URLs()
	n, sum, err = c.transfer(ctx, &http.Client{Timeout: c.o.timeout}, urls[0], urls[1])
	if err != nil {
		return 0, "", err
	}
	if p := c.dev.Status().Path; p != "direct" {
		return 0, "", fmt.Errorf("path is not direct: %q", p)
	}
	return n, sum, nil
}

// waitDirect returns once the device package reports the direct path, or after
// directWait or ctx, whichever ends first. It asks for nothing, so its caller
// registers an intent first. It reports nothing: a speed test reports its own
// error or the path it started on.
func (c *client) waitDirect(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, directWait)
	defer cancel()
	for gen := int64(0); c.dev.Status().Path != "direct"; {
		var err error
		if gen, err = c.dev.WaitChange(ctx, gen); err != nil {
			return
		}
	}
}

// fetchRegular reads the resources over the device's own HTTPS stack, as an app
// does when the device package advises regular.
func (c *client) fetchRegular(ctx context.Context) (n int64, sum string, err error) {
	return c.transfer(ctx, c.http, c.base.JoinPath("/meta").String(), c.base.JoinPath("/stream").String())
}

// transfer reads the metadata from metaURL and the stream from streamURL, and
// checks the stream's length and SHA-256 against the metadata.
func (c *client) transfer(ctx context.Context, hc *http.Client, metaURL, streamURL string) (int64, string, error) {
	var m meta
	if err := getJSON(ctx, hc, metaURL, &m); err != nil {
		return 0, "", fmt.Errorf("read metadata: %w", err)
	}
	n, sum, err := hashBody(ctx, hc, streamURL)
	if err != nil {
		return 0, "", fmt.Errorf("read stream: %w", err)
	}
	if n != m.StreamBytes || sum != m.StreamSHA256 {
		return 0, "", fmt.Errorf("stream is %d bytes with SHA-256 %s, metadata says %d bytes and %s", n, sum, m.StreamBytes, m.StreamSHA256)
	}
	return n, sum, nil
}

// get sends a GET and returns the response when it is a 200.
func get(ctx context.Context, hc *http.Client, rawURL string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, urlError(err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return resp, nil
}

// urlError drops the request URL from a transport error: the URL of a direct
// route carries the route's token.
func urlError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

func getJSON(ctx context.Context, hc *http.Client, rawURL string, v any) error {
	resp, err := get(ctx, hc, rawURL)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	return json.NewDecoder(io.LimitReader(resp.Body, maxResponse)).Decode(v)
}

// hashBody reads the whole body and returns its length and hex SHA-256.
func hashBody(ctx context.Context, hc *http.Client, rawURL string) (int64, string, error) {
	resp, err := get(ctx, hc, rawURL)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, resp.Body)
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}
