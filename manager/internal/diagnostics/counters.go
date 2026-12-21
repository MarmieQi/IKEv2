package diagnostics

import (
	"context"
	"encoding/json"
	"os/exec"
	"time"
)

func readCounters(ctx context.Context) map[string]uint64 {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	data, err := exec.CommandContext(ctx, "nft", "-j", "list", "table", "ip", "ikev2_diagnostics").Output()
	if err != nil {
		return nil
	}
	return parseCounters(data)
}
func parseCounters(data []byte) map[string]uint64 {
	var result struct {
		Nftables []struct {
			Counter *struct {
				Name    string
				Packets *uint64
			}
		}
	}
	if json.Unmarshal(data, &result) != nil {
		return nil
	}
	out := map[string]uint64{}
	for _, obj := range result.Nftables {
		if c := obj.Counter; c != nil && c.Packets != nil {
			out[c.Name] = *c.Packets
		}
	}
	for _, key := range []string{"rx500", "tx500", "rx4500", "tx4500", "ikeIn", "ikeOut"} {
		if _, ok := out[key]; !ok {
			return nil
		}
	}
	return out
}
