package main

import (
	"flag"
	"fmt"
	"os"
	"strconv"
	"time"
)

// appConfig is the fully-resolved configuration for one run of the
// wiretapper, gathered from flags with environment variables as fallback
// defaults (flags always win if both are set).
type appConfig struct {
	iface           string
	bpfFilter       string
	promiscuous     bool
	snapLen         int
	agentHostname   string
	flushInterval   time.Duration
	apiBaseURL      string
	apiKey          string
	batchSize       int
	batchInterval   time.Duration
	requestTimeout  time.Duration
	shutdownTimeout time.Duration
	logLevel        string
	listInterfaces  bool
}

func parseConfig(args []string) (appConfig, error) {
	fs := flag.NewFlagSet("wiretapper", flag.ContinueOnError)

	cfg := appConfig{}
	fs.StringVar(&cfg.iface, "iface", os.Getenv("WIRETAPPER_IFACE"), "network interface to capture on, e.g. en0 (see -list-interfaces)")
	fs.StringVar(&cfg.bpfFilter, "filter", envOr("WIRETAPPER_BPF_FILTER", "ip or ip6"), "BPF filter expression applied at capture time")
	fs.BoolVar(&cfg.promiscuous, "promisc", envOrBool("WIRETAPPER_PROMISC", true), "capture in promiscuous mode")
	fs.IntVar(&cfg.snapLen, "snaplen", envOrInt("WIRETAPPER_SNAPLEN", 262144), "max bytes captured per packet")
	fs.StringVar(&cfg.agentHostname, "agent-hostname", os.Getenv("WIRETAPPER_AGENT_HOSTNAME"), "hostname reported with every flow (defaults to os.Hostname())")
	fs.DurationVar(&cfg.flushInterval, "flush-interval", envOrDuration("WIRETAPPER_FLUSH_INTERVAL", 10*time.Second), "how often captured flows are aggregated and handed off for upload")

	fs.StringVar(&cfg.apiBaseURL, "api-url", envOr("MONNET_API_URL", "http://localhost:8080"), "monnet-api base URL")
	fs.StringVar(&cfg.apiKey, "api-key", os.Getenv("MONNET_INGEST_API_KEY"), "shared secret sent as X-API-Key; must match monnet.ingest.api-key on the server")
	fs.IntVar(&cfg.batchSize, "batch-size", envOrInt("WIRETAPPER_BATCH_SIZE", 500), "max flow records per upload request")
	fs.DurationVar(&cfg.batchInterval, "batch-interval", envOrDuration("WIRETAPPER_BATCH_INTERVAL", 5*time.Second), "max time a partial batch waits before being uploaded")
	fs.DurationVar(&cfg.requestTimeout, "request-timeout", envOrDuration("WIRETAPPER_REQUEST_TIMEOUT", 10*time.Second), "per-request HTTP timeout")
	fs.DurationVar(&cfg.shutdownTimeout, "shutdown-timeout", envOrDuration("WIRETAPPER_SHUTDOWN_TIMEOUT", 15*time.Second), "how long to wait for queued flows to upload after a shutdown signal before aborting")

	fs.StringVar(&cfg.logLevel, "log-level", envOr("WIRETAPPER_LOG_LEVEL", "info"), "log level: debug, info, warn, error")
	fs.BoolVar(&cfg.listInterfaces, "list-interfaces", false, "list capturable network interfaces and exit")

	if err := fs.Parse(args); err != nil {
		return appConfig{}, err
	}

	if !cfg.listInterfaces && cfg.iface == "" {
		return appConfig{}, fmt.Errorf("-iface is required (or set WIRETAPPER_IFACE); run with -list-interfaces to see available devices")
	}

	return cfg, nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envOrBool(key string, fallback bool) bool {
	if v := os.Getenv(key); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return fallback
}

func envOrInt(key string, fallback int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}

func envOrDuration(key string, fallback time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return fallback
}
