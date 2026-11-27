// Command wiretapper captures network traffic on a local interface,
// aggregates it into per-flow byte/packet counters, and uploads those
// counters to the monnet-api ingestion endpoint.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/gopacket/gopacket/pcap"

	"github.com/MonnetNM/monnet-wiretapper/pkg/capture"
	"github.com/MonnetNM/monnet-wiretapper/pkg/emit"
	"github.com/MonnetNM/monnet-wiretapper/pkg/model"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "wiretapper:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	cfg, err := parseConfig(args)
	if err != nil {
		return err
	}

	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: parseLevel(cfg.logLevel),
	})))

	if cfg.listInterfaces {
		return printInterfaces()
	}

	agentHostname := cfg.agentHostname
	if agentHostname == "" {
		if h, err := os.Hostname(); err == nil {
			agentHostname = h
		}
	}

	capturer, err := capture.New(capture.Config{
		Interface:     cfg.iface,
		BPFFilter:     cfg.bpfFilter,
		SnapLen:       int32(cfg.snapLen),
		Promiscuous:   cfg.promiscuous,
		ReadTimeout:   time.Second,
		FlushInterval: cfg.flushInterval,
		AgentHostname: agentHostname,
	})
	if err != nil {
		return err
	}

	emitClient, err := emit.New(emit.Config{
		BaseURL:        cfg.apiBaseURL,
		APIKey:         cfg.apiKey,
		BatchSize:      cfg.batchSize,
		BatchInterval:  cfg.batchInterval,
		RequestTimeout: cfg.requestTimeout,
	})
	if err != nil {
		capturer.Close()
		return err
	}

	if cfg.apiKey == "" {
		slog.Warn("no API key set; requests will be sent without X-API-Key (only works if monnet.ingest.api-key is unset on the server)")
	}

	slog.Info("wiretapper starting",
		"iface", cfg.iface,
		"filter", cfg.bpfFilter,
		"api_url", cfg.apiBaseURL,
		"agent_hostname", agentHostname,
	)

	records := make(chan model.FlowRecord, 1000)

	// captureCtx stops packet capture; canceling it makes Capturer.Run flush
	// whatever it has and close records. deliveryCtx scopes only in-flight
	// HTTP requests — canceling it is the "abandon uploads now" lever used
	// once the shutdown grace period runs out.
	captureCtx, stopCapture := context.WithCancel(context.Background())
	defer stopCapture()
	deliveryCtx, abortDelivery := context.WithCancel(context.Background())
	defer abortDelivery()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := capturer.Run(captureCtx, records); err != nil {
			slog.Error("capture stopped with error", "error", err)
		}
	}()
	go func() {
		defer wg.Done()
		emitClient.Run(deliveryCtx, records)
	}()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	sig := <-sigCh
	slog.Info("received signal, shutting down", "signal", sig.String())
	stopCapture()

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		slog.Info("shutdown complete")
	case sig := <-sigCh:
		slog.Warn("second signal received, aborting in-flight uploads", "signal", sig.String())
		abortDelivery()
		<-done
	case <-time.After(cfg.shutdownTimeout):
		slog.Warn("shutdown grace period elapsed, aborting in-flight uploads")
		abortDelivery()
		<-done
	}

	return nil
}

func parseLevel(level string) slog.Level {
	var l slog.Level
	if err := l.UnmarshalText([]byte(level)); err != nil {
		return slog.LevelInfo
	}
	return l
}

func printInterfaces() error {
	devices, err := pcap.FindAllDevs()
	if err != nil {
		return fmt.Errorf("list interfaces: %w", err)
	}
	for _, d := range devices {
		fmt.Printf("%s\t%s\n", d.Name, d.Description)
		for _, addr := range d.Addresses {
			fmt.Printf("\t%s\n", addr.IP)
		}
	}
	return nil
}
