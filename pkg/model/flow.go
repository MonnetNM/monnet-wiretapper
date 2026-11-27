// Package model holds the data shapes shared between capture and emit.
package model

import "time"

// FlowRecord is one aggregated flow: all packets seen for a given
// (protocol, sourceIP, sourcePort, destinationIP, destinationPort) tuple
// during a single flush window.
//
// Its JSON shape mirrors NetworkTrafficRecordDto in monnet-api
// (com.dev.adrian.velasquez.monnet.traffic.dto.NetworkTrafficRecordDto):
// field names and size limits must stay in sync with that DTO or the API
// will reject the batch with a 400.
type FlowRecord struct {
	CapturedAt      time.Time `json:"capturedAt"`
	Protocol        string    `json:"protocol"` // max 16 chars, e.g. "TCP", "UDP", "ICMP"
	SourceIP        string    `json:"sourceIp"` // max 45 chars (fits IPv6)
	SourcePort      *int      `json:"sourcePort,omitempty"`
	DestinationIP   string    `json:"destinationIp"` // max 45 chars
	DestinationPort *int      `json:"destinationPort,omitempty"`
	ByteCount       int64     `json:"byteCount"`
	PacketCount     *int64    `json:"packetCount,omitempty"`
	AgentHostname   *string   `json:"agentHostname,omitempty"` // max 255 chars
}

// FlowKey identifies the flow a packet belongs to. Two packets with the same
// key are aggregated into one FlowRecord for a given flush window.
type FlowKey struct {
	Protocol        string
	SourceIP        string
	SourcePort      int // 0 when the protocol has no ports (e.g. ICMP)
	DestinationIP   string
	DestinationPort int
}
