// Package replay loads a JSON "replay" file and replays each packet
// over the wire using pfuzz's internal packet-building and socket code.
//
// Each packet entry supports a per-packet `pause` field (Go duration
// string) that controls the wait time between that packet and the
// next one.  A global `pause` at the top level applies between every
// packet unless the per-packet value is non-zero (which overrides).
package replay

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"time"
)

// duration wraps time.Duration to support JSON string encoding ("100ms", "1s").
type duration time.Duration

func (d *duration) UnmarshalJSON(b []byte) error {
	s := string(b)
	if s[0] == '"' {
		s = s[1 : len(s)-1]
		parsed, err := time.ParseDuration(s)
		if err != nil {
			return fmt.Errorf("invalid duration %q: %w", s, err)
		}
		*d = duration(parsed)
		return nil
	}
	var n int64
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	*d = duration(n)
	return nil
}

func (d duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

func (d *duration) ToDuration() time.Duration {
	return time.Duration(*d)
}

// strOrInt accepts a JSON number or a JSON string.  Numbers are stored
// as int values; strings are stored raw so template expansion can run
// before numeric parsing.  Use .Int() to get the resolved value.
type strOrInt struct {
	raw   string
	intVal int
}

func (s *strOrInt) UnmarshalJSON(b []byte) error {
	if b[0] == '"' {
		// Raw string — keep it for template expansion.
		s.raw = string(b[1 : len(b)-1])
		return nil
	}
	var v int
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	s.intVal = v
	s.raw = ""
	return nil
}

func (s *strOrInt) Int() (int, error) {
	if s.raw != "" {
		v, err := strconv.Atoi(s.raw)
		if err != nil {
			return 0, fmt.Errorf("cannot parse %q as int: %w", s.raw, err)
		}
		s.intVal = v
		s.raw = ""
		return v, nil
	}
	return s.intVal, nil
}

// MustInt returns the int value, panicking if unresolved.
// Only call after template resolution is complete.
func (s *strOrInt) MustInt() int {
	v, err := s.Int()
	if err != nil {
		panic("replay: strOrInt not resolved: " + err.Error())
	}
	return v
}

// strOrUint32 is like strOrInt but for uint32 values.
type strOrUint32 struct {
	raw    string
	uintVal uint32
}

func (s *strOrUint32) UnmarshalJSON(b []byte) error {
	if b[0] == '"' {
		s.raw = string(b[1 : len(b)-1])
		return nil
	}
	var v uint32
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	s.uintVal = v
	s.raw = ""
	return nil
}

func (s *strOrUint32) Uint32() (uint32, error) {
	if s.raw != "" {
		v, err := strconv.ParseUint(s.raw, 10, 32)
		if err != nil {
			return 0, fmt.Errorf("cannot parse %q as uint32: %w", s.raw, err)
		}
		s.uintVal = uint32(v)
		s.raw = ""
		return s.uintVal, nil
	}
	return s.uintVal, nil
}

func (s *strOrUint32) MustUint32() uint32 {
	v, err := s.Uint32()
	if err != nil {
		panic("replay: strOrUint32 not resolved: " + err.Error())
	}
	return v
}

// strOrBool is like strOrInt but for bool values.
type strOrBool struct {
	raw    string
	boolVal bool
}

func (s *strOrBool) UnmarshalJSON(b []byte) error {
	if b[0] == '"' {
		s.raw = string(b[1 : len(b)-1])
		return nil
	}
	var v bool
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	s.boolVal = v
	s.raw = ""
	return nil
}

func (s *strOrBool) Bool() (bool, error) {
	if s.raw != "" {
		v, err := strconv.ParseBool(s.raw)
		if err != nil {
			return false, fmt.Errorf("cannot parse %q as bool: %w", s.raw, err)
		}
		s.boolVal = v
		s.raw = ""
		return s.boolVal, nil
	}
	return s.boolVal, nil
}

// ResolveTemplates applies template expansion to any unresolved strOr* fields.
// It is called by Config.ResolveTemplates after the packet's string fields
// have been interpolated.
func (p *Packet) ResolveTemplates(ctx *TemplateContext) error {
	if p.TTL != nil {
		if _, err := p.TTL.Int(); err != nil {
			return err
		}
	}
	if p.ID != nil {
		if _, err := p.ID.Int(); err != nil {
			return err
		}
	}
	if p.DSCP != nil {
		if _, err := p.DSCP.Int(); err != nil {
			return err
		}
	}
	if p.DF != nil {
		if _, err := p.DF.Bool(); err != nil {
			return err
		}
	}
	if p.SrcPort != nil {
		if _, err := p.SrcPort.Int(); err != nil {
			return err
		}
	}
	if p.DstPort != nil {
		if _, err := p.DstPort.Int(); err != nil {
			return err
		}
	}
	if p.Seq != nil {
		if _, err := p.Seq.Uint32(); err != nil {
			return err
		}
	}
	if p.Ack != nil {
		if _, err := p.Ack.Uint32(); err != nil {
			return err
		}
	}
	if p.Window != nil {
		if _, err := p.Window.Int(); err != nil {
			return err
		}
	}
	if p.UDPSrcPort != nil {
		if _, err := p.UDPSrcPort.Int(); err != nil {
			return err
		}
	}
	if p.UDPDstPort != nil {
		if _, err := p.UDPDstPort.Int(); err != nil {
			return err
		}
	}
	if p.ICMPType != nil {
		if _, err := p.ICMPType.Int(); err != nil {
			return err
		}
	}
	if p.ICMPCode != nil {
		if _, err := p.ICMPCode.Int(); err != nil {
			return err
		}
	}
	if p.ICMPID != nil {
		if _, err := p.ICMPID.Int(); err != nil {
			return err
		}
	}
	if p.ICMPSeq != nil {
		if _, err := p.ICMPSeq.Int(); err != nil {
			return err
		}
	}
	if p.OSPFHi != nil {
		if _, err := p.OSPFHi.Int(); err != nil {
			return err
		}
	}
	if p.OSPFDp != nil {
		if _, err := p.OSPFDp.Int(); err != nil {
			return err
		}
	}
	if p.OSPFDi != nil {
		if _, err := p.OSPFDi.Int(); err != nil {
			return err
		}
	}
	if p.Repeat != nil {
		if _, err := p.Repeat.Int(); err != nil {
			return err
		}
	}

	return nil
}

// ── JSON schema ────────────────────────────────────────────────────

// Config is the top-level replay configuration file.
type Config struct {
	// Interface is the network interface to replay on.
	// Optional — auto-detected if blank.
	Interface string `json:"interface,omitempty"`

	// Pause is the default duration to wait between every packet.
	// A per-packet pause (if set) overrides this value.
	Pause duration `json:"pause,omitempty"`

	// Vars is a map of custom variable names to values for template
	// substitution.  Referenced as ${MYVAR} in string fields.
	// Environment variables take precedence when expanded.
	Vars map[string]string `json:"vars,omitempty"`

	// Packets is the ordered sequence of packets to send.
	Packets []Packet `json:"packets"`

	// DryRun, if true, prints each packet as hex but never transmits.
	DryRun bool `json:"dry_run,omitempty"`
}

// Packet represents a single frame to replay.
type Packet struct {
	// Type is one of: tcp, udp, icmp, ospf, arp, ethernet.
	Type string `json:"type"`

	// Pause is the per-packet wait duration (Go duration string).
	// A set value overrides Config.Pause.  Zero/neg means "use global".
	Pause duration `json:"pause,omitempty"`

	// Repeat is the number of times to send this packet.
	// 0 (default/omitted) = send once, N > 0 = send N times, -1 = infinite.
	// Supports template expansion (e.g. "{1..3}" or "${REPEAT}").
	Repeat *strOrInt `json:"repeat,omitempty"`

	// Ethernet-level fields.
	DstMAC string `json:"dst_mac,omitempty"`
	SrcMAC string `json:"src_mac,omitempty"`
	Ether  string `json:"eth_type,omitempty"` // e.g. "0x0800", "0x0806"

	// IP-level fields (shared across TCP, UDP, ICMP, OSPF).
	SrcIP  string      `json:"ip_src,omitempty"`
	DstIP  string      `json:"ip_dst,omitempty"`
	Proto  string      `json:"ip_proto,omitempty"`
	TTL    *strOrInt   `json:"ip_ttl,omitempty"`
	ID     *strOrInt   `json:"ip_id,omitempty"`
	DSCP   *strOrInt   `json:"ip_dscp,omitempty"`
	DF     *strOrBool  `json:"ip_df,omitempty"`

	// TCP-specific fields.
	SrcPort   *strOrInt    `json:"tcp_sport,omitempty"`
	DstPort   *strOrInt    `json:"tcp_dport,omitempty"`
	Seq       *strOrUint32 `json:"tcp_seq,omitempty"`
	Ack       *strOrUint32 `json:"tcp_ack,omitempty"`
	Flags     string       `json:"tcp_flags,omitempty"`
	Window    *strOrInt    `json:"tcp_window,omitempty"`
	TCPPayload string      `json:"tcp_payload,omitempty"`

	// UDP-specific fields.
	UDPSrcPort *strOrInt `json:"udp_sport,omitempty"`
	UDPDstPort *strOrInt `json:"udp_dport,omitempty"`
	UDPPayload string    `json:"udp_payload,omitempty"`

	// ICMP-specific fields.
	ICMPType   *strOrInt `json:"icmp_type,omitempty"`
	ICMPCode   *strOrInt `json:"icmp_code,omitempty"`
	ICMPID     *strOrInt `json:"icmp_id,omitempty"`
	ICMPSeq    *strOrInt `json:"icmp_seq,omitempty"`
	ICMPPayload string   `json:"icmp_payload,omitempty"`

	// OSPF-specific fields.
	OSPFType  string     `json:"ospf_type,omitempty"`
	OSPFRid   string     `json:"ospf_rid,omitempty"`
	OSPFAid   string     `json:"ospf_aid,omitempty"`
	OSPFNet   string     `json:"ospf_net,omitempty"`
	OSPFHi    *strOrInt  `json:"ospf_hello_int,omitempty"`
	OSPFDp    *strOrInt  `json:"ospf_dr_pri,omitempty"`
	OSPFDi    *strOrInt  `json:"ospf_dead_int,omitempty"`
	OSPFDR    string     `json:"ospf_dr,omitempty"`
	OSPFFDR   string     `json:"ospf_fdr,omitempty"`
	OSPFNbr   string     `json:"ospf_neighbors,omitempty"`
	OSPFLSA   string     `json:"ospf_lsa,omitempty"`

	// ARP-specific fields.
	ARPOp     string `json:"arp_op,omitempty"`
	ARPSrcIP  string `json:"arp_src,omitempty"`
	ARPDstIP  string `json:"arp_dst,omitempty"`
	ARPSrcMAC string `json:"arp_src_mac,omitempty"`
	ARPDstMAC string `json:"arp_dst_mac,omitempty"`
}

// ── Loading ────────────────────────────────────────────────────────

// Load reads and parses a JSON replay configuration file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read replay file: %w", err)
	}

	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse replay config: %w", err)
	}

	if len(cfg.Packets) == 0 {
		return nil, fmt.Errorf("no packets in replay config")
	}

	// Resolve templates: var substitution, env vars, range expansion.
	ctx := NewTemplateContext(cfg.Vars)
	resolved, err := cfg.ResolveTemplates(ctx)
	if err != nil {
		return nil, fmt.Errorf("resolve templates: %w", err)
	}

	// Now resolve any strOr* fields in the expanded packets.
	for i := range resolved.Packets {
		if err := resolved.Packets[i].ResolveTemplates(ctx); err != nil {
			return nil, fmt.Errorf("resolve packet %d values: %w", i, err)
		}
	}

	return resolved, nil
}

// ── Duration helpers ───────────────────────────────────────────────

// DurationOrDefault returns the effective pause: per-packet if set,
// otherwise the global default, or zero if neither is set.
func (p *Packet) DurationOrDefault(global duration) time.Duration {
	if p.Pause > 0 {
		return p.Pause.ToDuration()
	}
	if global > 0 {
		return global.ToDuration()
	}
	return 0
}
