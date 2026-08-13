package replay

import (
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	varRe = regexp.MustCompile(`\$\{([a-zA-Z_][a-zA-Z0-9_]*)(?::([^}]*))?\}`)
	envRe = regexp.MustCompile(`\$\{([a-zA-Z_][a-zA-Z0-9_]*)\}`)
	rangeRe = regexp.MustCompile(`\{(\d+)\.\.(\d+)\}`)
)

// TemplateContext holds everything needed to expand templates.
type TemplateContext struct {
	Vars map[string]string
}

func NewTemplateContext(vars map[string]string) *TemplateContext {
	if vars == nil {
		vars = make(map[string]string)
	}
	return &TemplateContext{Vars: vars}
}

// ResolveTemplates interpolates variables and expands ranges across all packet strings.
func (c *Config) ResolveTemplates(ctx *TemplateContext) (*Config, error) {
	resolved := *c
	resolved.Packets = make([]Packet, 0, len(c.Packets))
	for _, pkt := range c.Packets {
		expanded, err := c.expandPacket(pkt, ctx)
		if err != nil {
			return nil, err
		}
		resolved.Packets = append(resolved.Packets, expanded...)
	}
	return &resolved, nil
}

// ── Packet field list ──────────────────────────────────────────────

// stringFields returns all string packet fields for iteration.
// The returned pointers reference the packet struct's fields directly.
func stringFields(pkt *Packet) []*string {
	return []*string{
		&pkt.Type, &pkt.DstMAC, &pkt.SrcMAC, &pkt.Ether,
		&pkt.SrcIP, &pkt.DstIP, &pkt.Proto,
		&pkt.TCPPayload, &pkt.UDPPayload, &pkt.ICMPPayload,
		&pkt.OSPFType, &pkt.OSPFRid, &pkt.OSPFAid, &pkt.OSPFNet,
		&pkt.OSPFDR, &pkt.OSPFFDR, &pkt.OSPFNbr, &pkt.OSPFLSA,
		&pkt.ARPOp, &pkt.ARPSrcIP, &pkt.ARPDstIP,
		&pkt.ARPSrcMAC, &pkt.ARPDstMAC, &pkt.Flags,
	}
}

// strOrIntFields returns all strOr* packet fields for interpolation.
func strOrIntFields(pkt *Packet) []any {
	var fields []any
	if v := pkt.TTL; v != nil { fields = append(fields, v) }
	if v := pkt.ID; v != nil { fields = append(fields, v) }
	if v := pkt.DSCP; v != nil { fields = append(fields, v) }
	if v := pkt.DF; v != nil { fields = append(fields, v) }
	if v := pkt.SrcPort; v != nil { fields = append(fields, v) }
	if v := pkt.DstPort; v != nil { fields = append(fields, v) }
	if v := pkt.Seq; v != nil { fields = append(fields, v) }
	if v := pkt.Ack; v != nil { fields = append(fields, v) }
	if v := pkt.Window; v != nil { fields = append(fields, v) }
	if v := pkt.UDPSrcPort; v != nil { fields = append(fields, v) }
	if v := pkt.UDPDstPort; v != nil { fields = append(fields, v) }
	if v := pkt.ICMPType; v != nil { fields = append(fields, v) }
	if v := pkt.ICMPCode; v != nil { fields = append(fields, v) }
	if v := pkt.ICMPID; v != nil { fields = append(fields, v) }
	if v := pkt.ICMPSeq; v != nil { fields = append(fields, v) }
	if v := pkt.OSPFHi; v != nil { fields = append(fields, v) }
	if v := pkt.OSPFDp; v != nil { fields = append(fields, v) }
	if v := pkt.OSPFDi; v != nil { fields = append(fields, v) }
	if v := pkt.Repeat; v != nil { fields = append(fields, v) }
	return fields
}

// ── Expansion ──────────────────────────────────────────────────────

func (c *Config) expandPacket(pkt Packet, ctx *TemplateContext) ([]Packet, error) {
	strs := stringFields(&pkt)

	// Find fields with range expressions.
	type rangeField struct {
		fieldIdx int     // index into strs array
		expanded []string
	}
	var ranges []rangeField
	for i, ptr := range strs {
		if *ptr == "" {
			continue
		}
		exp := expandRange(*ptr)
		if len(exp) > 1 {
			ranges = append(ranges, rangeField{fieldIdx: i, expanded: exp})
		}
	}

	// Build cartesian product of range indices.
	combos := cartesianProduct(len(ranges), func(ri int) int {
		return len(ranges[ri].expanded)
	})

	// Build one resolved packet per combination.
	out := make([]Packet, 0, len(combos))
	for _, combo := range combos {
		resolved := pkt
		resStrs := stringFields(&resolved)
		for ri, idx := range combo {
			*resStrs[ranges[ri].fieldIdx] = ranges[ri].expanded[idx]
		}
		// Interpolate vars in all string fields.
		for _, ptr := range stringFields(&resolved) {
			*ptr = interpolateStrings(*ptr, ctx)
		}
		// Interpolate vars in strOr* raw values.
		for _, f := range strOrIntFields(&resolved) {
			setRaw(f, interpolateStrings(getRaw(f), ctx))
		}
		out = append(out, resolved)
	}
	return out, nil
}

// ── String interpolation ──────────────────────────────────────────

func interpolateStrings(s string, ctx *TemplateContext) string {
	if s == "" {
		return s
	}
	// Expand {min..max} ranges first.
	s = rangeRe.ReplaceAllStringFunc(s, func(m string) string {
		sub := rangeRe.FindStringSubmatch(m)
		a, _ := strconv.Atoi(sub[1])
		b, _ := strconv.Atoi(sub[2])
		var parts []string
		for i := a; i <= b; i++ {
			parts = append(parts, strconv.Itoa(i))
		}
		return strings.Join(parts, ",")
	})
	// Expand ${VAR} and ${VAR:default}.
	s = varRe.ReplaceAllStringFunc(s, func(m string) string {
		sub := varRe.FindStringSubmatch(m)
		name := sub[1]
		if val, ok := ctx.Vars[name]; ok {
			return val
		}
		if val, ok := os.LookupEnv(name); ok {
			return val
		}
		if sub[2] != "" {
			return sub[2]
		}
		return m
	})
	return s
}

// ── Range expansion ────────────────────────────────────────────────

// expandRange expands {min..max} in a string, returning one value per
// range occurrence. Returns the original string if no range found.
func expandRange(s string) []string {
	matches := rangeRe.FindAllStringSubmatch(s, -1)
	if len(matches) == 0 {
		return []string{s}
	}
	// Collect range boundaries as [min, max] pairs.
	var bounds [][2]int
	for _, m := range matches {
		a, _ := strconv.Atoi(m[1])
		b, _ := strconv.Atoi(m[2])
		bounds = append(bounds, [2]int{a, b})
	}
	// Build cartesian product of index offsets within each range.
	combos := cartesianProduct(len(bounds), func(ri int) int {
		return bounds[ri][1] - bounds[ri][0] + 1
	})
	var results []string
	for _, combo := range combos {
		s2 := s
		matchIdx := 0
		s2 = rangeRe.ReplaceAllStringFunc(s2, func(m string) string {
			sub := rangeRe.FindStringSubmatch(m)
			minVal, _ := strconv.Atoi(sub[1])
			val := minVal + combo[matchIdx]
			matchIdx++
			return strconv.Itoa(val)
		})
		results = append(results, s2)
	}
	return results
}

// ── Helpers ────────────────────────────────────────────────────────

// cartesianProduct returns all combinations of indices for the given sizes.
// sizes[i] = number of choices for dimension i.
// Returns [][]int where each inner slice has len(sizes) elements.
func cartesianProduct(n int, sizeFn func(int) int) [][]int {
	if n == 0 {
		return [][]int{{}}
	}
	// Compute total combinations.
	total := 1
	for i := 0; i < n; i++ {
		total *= sizeFn(i)
	}
	// Compute strides: strides[i] = product of sizes[i+1..n-1].
	strides := make([]int, n)
	strides[n-1] = 1
	for i := n - 2; i >= 0; i-- {
		strides[i] = strides[i+1] * sizeFn(i+1)
	}
	// Decode each combo index.
	combos := make([][]int, total)
	for ci := 0; ci < total; ci++ {
		idx := make([]int, n)
		for i := 0; i < n; i++ {
			idx[i] = (ci / strides[i]) % sizeFn(i)
		}
		combos[ci] = idx
	}
	return combos
}

// stringsField dereferences a *string pointer.
func stringsField(p *string) *string { return p }

// sortStringMap returns the keys of m in sorted order.
func sortStringMap(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// getRaw/setRaw access the .raw field of strOr* types via type assertion.
func getRaw(v any) string {
	switch x := v.(type) {
	case *strOrInt: return x.raw
	case *strOrBool: return x.raw
	case *strOrUint32: return x.raw
	}
	return ""
}
func setRaw(v any, val string) {
	switch x := v.(type) {
	case *strOrInt: x.raw = val
	case *strOrBool: x.raw = val
	case *strOrUint32: x.raw = val
	}
}
