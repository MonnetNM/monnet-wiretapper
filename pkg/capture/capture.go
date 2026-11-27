// Package capture reads packets off a network interface with libpcap,
// decodes IP/TCP/UDP headers, and aggregates them into per-flow byte/packet
// counters that get flushed periodically for emit to upload.
package capture

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcap"

	"github.com/MonnetNM/monnet-wiretapper/pkg/model"
)

// Config controls how packets are captured and aggregated.
type Config struct {
	// Interface is the device to capture on, e.g. "en0" or "any" (Linux only).
	Interface string
	// BPFFilter is an optional tcpdump-style filter, e.g. "tcp or udp".
	BPFFilter string
	// SnapLen is the max bytes captured per packet. Only the headers are
	// decoded, so this can stay small; 262144 mirrors tcpdump's default.
	SnapLen int32
	// Promiscuous puts the interface into promiscuous mode, capturing
	// traffic not addressed to this host.
	Promiscuous bool
	// ReadTimeout bounds how long a single ReadPacketData call blocks; it's
	// what lets Run notice ctx cancellation promptly. Also used as the
	// underlying pcap buffer timeout.
	ReadTimeout time.Duration
	// FlushInterval is how often aggregated flows are emitted downstream.
	FlushInterval time.Duration
	// AgentHostname is attached to every flow record so the API can tell
	// which wiretapper instance reported it. Empty means omit it.
	AgentHostname string
}

// DefaultConfig returns sane defaults; callers only need to set Interface.
func DefaultConfig() Config {
	return Config{
		SnapLen:       262144,
		Promiscuous:   true,
		ReadTimeout:   time.Second,
		FlushInterval: 10 * time.Second,
	}
}

// aggregate accumulates counters for one flow within the current window.
type aggregate struct {
	byteCount   int64
	packetCount int64
}

// Capturer captures packets from one interface and aggregates them into
// flow records.
type Capturer struct {
	cfg    Config
	handle *pcap.Handle
}

// New opens the capture interface and applies the BPF filter, if any. The
// returned Capturer must be closed with Close once Run has returned, unless
// Run itself already tore it down (Run always closes the handle before
// returning).
func New(cfg Config) (*Capturer, error) {
	if cfg.Interface == "" {
		return nil, fmt.Errorf("capture: Interface must be set")
	}
	if cfg.SnapLen <= 0 {
		cfg.SnapLen = DefaultConfig().SnapLen
	}
	if cfg.ReadTimeout <= 0 {
		cfg.ReadTimeout = DefaultConfig().ReadTimeout
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = DefaultConfig().FlushInterval
	}

	handle, err := pcap.OpenLive(cfg.Interface, cfg.SnapLen, cfg.Promiscuous, cfg.ReadTimeout)
	if err != nil {
		return nil, fmt.Errorf("capture: open %q: %w", cfg.Interface, err)
	}

	if cfg.BPFFilter != "" {
		if err := handle.SetBPFFilter(cfg.BPFFilter); err != nil {
			handle.Close()
			return nil, fmt.Errorf("capture: set BPF filter %q: %w", cfg.BPFFilter, err)
		}
	}

	return &Capturer{cfg: cfg, handle: handle}, nil
}

// Close releases the underlying pcap handle. Safe to call more than once.
func (c *Capturer) Close() {
	if c.handle != nil {
		c.handle.Close()
	}
}

// Run captures and aggregates packets until ctx is canceled, sending one
// FlowRecord per flow to out on each flush tick. It flushes whatever is
// left in the current window before returning, then closes out. Run always
// closes the pcap handle before returning, so a subsequent Close is a no-op.
func (c *Capturer) Run(ctx context.Context, out chan<- model.FlowRecord) error {
	defer close(out)
	defer c.handle.Close()

	// ReadPacketData blocks for up to cfg.ReadTimeout; closing the handle
	// from another goroutine interrupts it promptly and makes it return
	// io.EOF, which is how this loop notices ctx cancellation.
	go func() {
		<-ctx.Done()
		c.handle.Close()
	}()

	linkType := c.handle.LinkType()
	flows := make(map[model.FlowKey]*aggregate)
	windowStart := time.Now()

	flush := func() {
		if len(flows) == 0 {
			windowStart = time.Now()
			return
		}
		capturedAt := time.Now()
		for key, agg := range flows {
			out <- toFlowRecord(key, agg, capturedAt, c.cfg.AgentHostname)
		}
		flows = make(map[model.FlowKey]*aggregate)
		windowStart = capturedAt
	}

	var readErr error
	for {
		if ctx.Err() != nil {
			break
		}

		data, _, err := c.handle.ReadPacketData()
		switch {
		case err == nil:
			if key, n, ok := decodeFlow(data, linkType); ok {
				agg := flows[key]
				if agg == nil {
					agg = &aggregate{}
					flows[key] = agg
				}
				agg.byteCount += n
				agg.packetCount++
			}
		case err == pcap.NextErrorTimeoutExpired:
			// No packet within ReadTimeout; fall through to the flush check.
		case err == io.EOF:
			// Handle was closed, either by ctx cancellation above or by an
			// external Close call.
			readErr = nil
			flush()
			return readErr
		default:
			slog.Warn("capture: read error, stopping", "error", err)
			readErr = err
			flush()
			return readErr
		}

		if time.Since(windowStart) >= c.cfg.FlushInterval {
			flush()
		}
	}

	flush()
	return nil
}

// decodeFlow extracts the flow key and payload length from one packet. ok
// is false for packets with no recognizable network layer (ARP, etc.) —
// those are counted by nothing and silently dropped, same as a firewall
// counter would.
func decodeFlow(data []byte, linkType layers.LinkType) (model.FlowKey, int64, bool) {
	packet := gopacket.NewPacket(data, linkType, gopacket.DecodeOptions{
		Lazy:   true,
		NoCopy: true,
	})

	net := packet.NetworkLayer()
	if net == nil {
		return model.FlowKey{}, 0, false
	}

	key := model.FlowKey{
		SourceIP:      net.NetworkFlow().Src().String(),
		DestinationIP: net.NetworkFlow().Dst().String(),
	}

	switch t := packet.TransportLayer().(type) {
	case *layers.TCP:
		key.Protocol = "TCP"
		key.SourcePort = int(t.SrcPort)
		key.DestinationPort = int(t.DstPort)
	case *layers.UDP:
		key.Protocol = "UDP"
		key.SourcePort = int(t.SrcPort)
		key.DestinationPort = int(t.DstPort)
	default:
		switch layer := net.(type) {
		case *layers.IPv4:
			key.Protocol = layer.Protocol.String()
		case *layers.IPv6:
			key.Protocol = layer.NextHeader.String()
		default:
			key.Protocol = "IP"
		}
	}

	return key, int64(len(data)), true
}

func toFlowRecord(key model.FlowKey, agg *aggregate, capturedAt time.Time, agentHostname string) model.FlowRecord {
	rec := model.FlowRecord{
		CapturedAt:    capturedAt,
		Protocol:      truncate(key.Protocol, 16),
		SourceIP:      truncate(key.SourceIP, 45),
		DestinationIP: truncate(key.DestinationIP, 45),
		ByteCount:     agg.byteCount,
		PacketCount:   &agg.packetCount,
	}
	if key.SourcePort != 0 {
		p := key.SourcePort
		rec.SourcePort = &p
	}
	if key.DestinationPort != 0 {
		p := key.DestinationPort
		rec.DestinationPort = &p
	}
	if agentHostname != "" {
		h := truncate(agentHostname, 255)
		rec.AgentHostname = &h
	}
	return rec
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}
