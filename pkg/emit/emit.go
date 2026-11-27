// Package emit batches flow records and uploads them to the monnet-api
// ingestion endpoint (POST /api/v1/traffic/ingest, see
// NetworkTrafficIngestController in monnet-api).
package emit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/MonnetNM/monnet-wiretapper/pkg/model"
)

// Config controls batching and delivery of flow records to the API.
type Config struct {
	// BaseURL is the monnet-api base URL, e.g. "http://localhost:8080".
	BaseURL string
	// APIKey is sent as the X-API-Key header; must match monnet.ingest.api-key
	// on the server. Empty is allowed only against a server that has left
	// that setting unset (dev only).
	APIKey string
	// BatchSize is the max number of records per POST.
	BatchSize int
	// BatchInterval is the longest a partial batch waits before being sent,
	// so low-traffic periods still flush promptly instead of stalling.
	BatchInterval time.Duration
	// RequestTimeout bounds a single HTTP POST.
	RequestTimeout time.Duration
	// MaxRetries is how many additional attempts a batch gets after the
	// first failure, with exponential backoff between them.
	MaxRetries int
}

// DefaultConfig returns sane defaults; callers still need to set BaseURL
// and APIKey.
func DefaultConfig() Config {
	return Config{
		BatchSize:      500,
		BatchInterval:  5 * time.Second,
		RequestTimeout: 10 * time.Second,
		MaxRetries:     3,
	}
}

type ingestRequest struct {
	Records []model.FlowRecord `json:"records"`
}

type ingestResponse struct {
	Accepted int `json:"accepted"`
}

// Client batches and uploads flow records.
type Client struct {
	cfg  Config
	http *http.Client
}

// New validates cfg and returns a ready-to-use Client.
func New(cfg Config) (*Client, error) {
	if cfg.BaseURL == "" {
		return nil, fmt.Errorf("emit: BaseURL must be set")
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = DefaultConfig().BatchSize
	}
	if cfg.BatchInterval <= 0 {
		cfg.BatchInterval = DefaultConfig().BatchInterval
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = DefaultConfig().RequestTimeout
	}
	if cfg.MaxRetries < 0 {
		cfg.MaxRetries = DefaultConfig().MaxRetries
	}

	return &Client{
		cfg: cfg,
		http: &http.Client{
			Timeout: cfg.RequestTimeout,
		},
	}, nil
}

// Run reads flow records from in, batches them by size and time, and POSTs
// each batch to the API. It returns once in is closed and any final partial
// batch has been sent (or given up on).
//
// ctx scopes only the individual HTTP requests, not the drain loop itself —
// Run keeps draining in until it's closed even if ctx is canceled, so a
// caller that wants capture stopped but delivery of what's already queued
// preserved should cancel capture's context and close in, not this ctx.
// Canceling ctx is the "abandon in-flight sends" lever for a hard shutdown
// deadline: it makes any request in progress or still to come fail fast
// instead of retrying with backoff.
func (c *Client) Run(ctx context.Context, in <-chan model.FlowRecord) {
	batch := make([]model.FlowRecord, 0, c.cfg.BatchSize)
	timer := time.NewTimer(c.cfg.BatchInterval)
	defer timer.Stop()

	send := func() {
		if len(batch) == 0 {
			return
		}
		c.sendWithRetry(ctx, batch)
		batch = batch[:0]
	}

	for {
		select {
		case rec, ok := <-in:
			if !ok {
				send()
				return
			}
			batch = append(batch, rec)
			if len(batch) >= c.cfg.BatchSize {
				send()
				timer.Reset(c.cfg.BatchInterval)
			}
		case <-timer.C:
			send()
			timer.Reset(c.cfg.BatchInterval)
		}
	}
}

func (c *Client) sendWithRetry(ctx context.Context, batch []model.FlowRecord) {
	body, err := json.Marshal(ingestRequest{Records: batch})
	if err != nil {
		slog.Error("emit: marshal batch", "error", err, "records", len(batch))
		return
	}

	var lastErr error
	for attempt := 0; attempt <= c.cfg.MaxRetries; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(attempt) * time.Second
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				slog.Warn("emit: dropping batch, shutting down mid-retry", "records", len(batch))
				return
			}
		}

		if err := c.send(ctx, body); err != nil {
			lastErr = err
			slog.Warn("emit: send failed, will retry", "attempt", attempt+1, "max_attempts", c.cfg.MaxRetries+1, "error", err)
			continue
		}

		lastErr = nil
		break
	}

	if lastErr != nil {
		slog.Error("emit: giving up on batch", "records", len(batch), "error", lastErr)
	}
}

func (c *Client) send(ctx context.Context, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.BaseURL+"/api/v1/traffic/ingest", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if c.cfg.APIKey != "" {
		req.Header.Set("X-API-Key", c.cfg.APIKey)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("do request: %w", err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("unexpected status %d: %s", resp.StatusCode, respBody)
	}

	var parsed ingestResponse
	if err := json.Unmarshal(respBody, &parsed); err == nil {
		slog.Debug("emit: batch accepted", "accepted", parsed.Accepted)
	}

	return nil
}
