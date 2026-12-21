package diagnostics

import "github.com/strongswan/govici/vici"

type Health struct {
	Total, Idle, Associations, HalfOpen uint64
	Critical, High, Medium, Low         uint64
	Uptime                              string
}

func parseHealth(m *vici.Message) *Health {
	var h Health
	if !numbers(section(m, "workers"), map[string]*uint64{"total": &h.Total, "idle": &h.Idle}) ||
		!numbers(section(m, "ikesas"), map[string]*uint64{"total": &h.Associations, "half-open": &h.HalfOpen}) ||
		!numbers(section(m, "queues"), map[string]*uint64{"critical": &h.Critical, "high": &h.High, "medium": &h.Medium, "low": &h.Low}) {
		return nil
	}
	if up := section(m, "uptime"); up != nil {
		h.Uptime, _ = up.Get("running").(string)
	}
	return &h
}
