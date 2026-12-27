package catalog

import (
	"sort"
	"strings"
	"time"
)

// Entry kinds reported in expiry summaries.
const (
	KindMCPShort = "mcp"
)

// ExpiryEntry is one attestation-bearing catalog entry in an expiry report.
type ExpiryEntry struct {
	Kind        string `json:"kind"` // agent | mcp | skill
	ID          string `json:"id"`
	Name        string `json:"name"`
	Owner       string `json:"owner,omitempty"`
	Expires     string `json:"expires"`
	DaysLeft    int    `json:"days_left"` // negative when expired (days since expiry)
	Status      string `json:"status"`    // expired | expiring | valid
	Environment string `json:"environment,omitempty"`
	Source      string `json:"source,omitempty"`
}

// ExpiryReport is the deterministic result of ExpiryAt: every entry with an
// attestation expiry date, split into expired and expiring buckets relative to
// a reference time and an optional "expiring before" date.
type ExpiryReport struct {
	GeneratedAt    string        `json:"generated_at"`
	Today          string        `json:"today"`                     // UTC date of the reference time
	ExpiringBefore string        `json:"expiring_before,omitempty"` // YYYY-MM-DD or empty when no window was requested
	Total          int           `json:"total"`                     // entries with an expiry date
	ExpiredCount   int           `json:"expired_count"`
	ExpiringCount  int           `json:"expiring_count"`
	ValidCount     int           `json:"valid_count"`
	Expired        []ExpiryEntry `json:"expired"`
	Expiring       []ExpiryEntry `json:"expiring"`
}

// HasIssues reports whether any attestation is expired or expiring in the
// configured window.
func (r ExpiryReport) HasIssues() bool {
	return r.ExpiredCount > 0 || r.ExpiringCount > 0
}

// ExpiryAt classifies every entry that has an attestation expiry date relative
// to now (UTC date). An attestation is valid through its expiry date and
// expired the next day. When expiringBefore (YYYY-MM-DD) is non-empty, entries
// that are not yet expired but expire on or before that date are reported in
// Expiring. Both lists are sorted by (expires, kind, id). An invalid
// expiringBefore returns an error.
func (c *Catalog) ExpiryAt(now time.Time, expiringBefore string) (ExpiryReport, error) {
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	today := now.Format("2006-01-02")
	cutoff := strings.TrimSpace(expiringBefore)
	if cutoff != "" {
		if err := ValidateDate(cutoff); err != nil {
			return ExpiryReport{}, err
		}
	}
	rep := ExpiryReport{
		GeneratedAt:    now.Format(time.RFC3339),
		Today:          today,
		ExpiringBefore: cutoff,
		Expired:        []ExpiryEntry{},
		Expiring:       []ExpiryEntry{},
	}
	add := func(kind, id, name, owner, env, source string, att *Attestation) {
		if att == nil || strings.TrimSpace(att.Expires) == "" {
			return
		}
		exp := strings.TrimSpace(att.Expires)
		expDay, err := time.Parse("2006-01-02", exp)
		if err != nil {
			return
		}
		todayDay, _ := time.Parse("2006-01-02", today)
		daysLeft := int(expDay.Sub(todayDay).Hours() / 24)
		e := ExpiryEntry{
			Kind: kind, ID: id, Name: name, Owner: firstNonEmpty(att.Owner, owner), Expires: exp,
			DaysLeft: daysLeft, Environment: env, Source: source,
		}
		rep.Total++
		switch {
		case exp < today:
			e.Status = "expired"
			rep.Expired = append(rep.Expired, e)
			rep.ExpiredCount++
		case cutoff != "" && exp <= cutoff:
			e.Status = "expiring"
			rep.Expiring = append(rep.Expiring, e)
			rep.ExpiringCount++
		default:
			e.Status = "valid"
			rep.ValidCount++
		}
	}
	for _, a := range c.Agents {
		add(KindAgent, a.ID, a.Name, a.Owner, a.Environment, a.Source, a.Attestation)
	}
	for _, m := range c.MCPServers {
		add(KindMCPShort, m.ID, m.Name, m.Owner, m.Environment, m.Source, m.Attestation)
	}
	for _, s := range c.Skills {
		add(KindSkill, s.ID, s.Name, firstNonEmpty(s.AgentName, s.Owner), s.Environment, s.Source, s.Attestation)
	}
	sortExpiryEntries(rep.Expired)
	sortExpiryEntries(rep.Expiring)
	return rep, nil
}

func sortExpiryEntries(list []ExpiryEntry) {
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].Expires != list[j].Expires {
			return list[i].Expires < list[j].Expires
		}
		if list[i].Kind != list[j].Kind {
			return list[i].Kind < list[j].Kind
		}
		return list[i].ID < list[j].ID
	})
}

// ExpiringDate returns the YYYY-MM-DD date that is days after the UTC date of
// now. days must be >= 0.
func ExpiringDate(now time.Time, days int) string {
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	day, _ := time.Parse("2006-01-02", now.Format("2006-01-02"))
	return day.AddDate(0, 0, days).Format("2006-01-02")
}
