package catalog

import (
	"fmt"
	"strings"
	"time"
)

// Annotation describes changes to an entry's ownership/attestation metadata.
type Annotation struct {
	Owner       string // sets the entry owner and attestation owner
	Expires     string // YYYY-MM-DD; sets the attestation expiry
	Note        string // free-form attestation note
	Clear       bool   // remove the attestation entirely
	ClearExpiry bool   // remove only the expiry date
	Now         string // RFC3339 timestamp recorded as attestation updated_at
}

// IsEmpty reports whether the annotation would change nothing.
func (a Annotation) IsEmpty() bool {
	return strings.TrimSpace(a.Owner) == "" && strings.TrimSpace(a.Expires) == "" &&
		strings.TrimSpace(a.Note) == "" && !a.Clear && !a.ClearExpiry
}

// Validate checks annotation options before any catalog entry is modified.
func (a Annotation) Validate() error {
	if a.IsEmpty() {
		return fmt.Errorf("nothing to annotate: specify --owner, --expires, --note, --clear or --clear-expiry")
	}
	if a.Clear && (strings.TrimSpace(a.Owner) != "" || strings.TrimSpace(a.Expires) != "" || strings.TrimSpace(a.Note) != "" || a.ClearExpiry) {
		return fmt.Errorf("--clear cannot be combined with --owner, --expires, --note or --clear-expiry")
	}
	if a.ClearExpiry && strings.TrimSpace(a.Expires) != "" {
		return fmt.Errorf("--clear-expiry cannot be combined with --expires")
	}
	if e := strings.TrimSpace(a.Expires); e != "" {
		if _, err := time.Parse("2006-01-02", e); err != nil {
			return fmt.Errorf("invalid --expires %q (want YYYY-MM-DD)", a.Expires)
		}
	}
	if ts := strings.TrimSpace(a.Now); ts != "" {
		if _, err := time.Parse(time.RFC3339, ts); err != nil {
			return fmt.Errorf("invalid --now %q (want RFC3339)", a.Now)
		}
	}
	return nil
}

// Annotate applies ownership/attestation metadata to every entry ID listed.
// It is atomic: if any ID is unknown or the annotation is invalid, the catalog
// is left unchanged. It returns the number of entries updated.
func (c *Catalog) Annotate(ids []string, a Annotation) (int, error) {
	if err := a.Validate(); err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, fmt.Errorf("annotate requires at least one catalog entry ID")
	}
	// Resolve all IDs first so a typo cannot leave a partially annotated catalog.
	apply := make([]func(Annotation) *Attestation, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			return 0, fmt.Errorf("empty catalog entry ID")
		}
		target, ok := c.findEntry(id)
		if !ok {
			return 0, fmt.Errorf("catalog entry %q not found", id)
		}
		apply = append(apply, target)
	}
	now := strings.TrimSpace(a.Now)
	if now == "" {
		now = time.Now().UTC().Format(time.RFC3339)
	}
	a.Now = now
	for _, set := range apply {
		set(a)
	}
	c.UpdatedAt = now
	c.Normalize()
	return len(ids), nil
}

// findEntry returns a setter for the attestation pointer of the entry with id.
// The setter applies the annotation and returns the resulting attestation.
func (c *Catalog) findEntry(id string) (func(Annotation) *Attestation, bool) {
	for i := range c.Agents {
		if c.Agents[i].ID == id {
			a := &c.Agents[i]
			return func(ann Annotation) *Attestation {
				a.Attestation = applyAnnotation(&a.Owner, a.Attestation, ann)
				return a.Attestation
			}, true
		}
	}
	for i := range c.MCPServers {
		if c.MCPServers[i].ID == id {
			m := &c.MCPServers[i]
			return func(ann Annotation) *Attestation {
				m.Attestation = applyAnnotation(&m.Owner, m.Attestation, ann)
				return m.Attestation
			}, true
		}
	}
	for i := range c.Skills {
		if c.Skills[i].ID == id {
			s := &c.Skills[i]
			return func(ann Annotation) *Attestation {
				s.Attestation = applyAnnotation(&s.Owner, s.Attestation, ann)
				return s.Attestation
			}, true
		}
	}
	return nil, false
}

func applyAnnotation(owner *string, att *Attestation, a Annotation) *Attestation {
	if a.Clear {
		return nil
	}
	cp := Attestation{}
	if att != nil {
		cp = *att
	}
	if o := strings.TrimSpace(a.Owner); o != "" {
		cp.Owner = o
		*owner = o
	}
	if e := strings.TrimSpace(a.Expires); e != "" {
		cp.Expires = e
	}
	if n := strings.TrimSpace(a.Note); n != "" {
		cp.Note = n
	}
	if a.ClearExpiry {
		cp.Expires = ""
	}
	if cp.Owner == "" && cp.Expires == "" && cp.Note == "" {
		return nil
	}
	cp.UpdatedAt = firstNonEmpty(strings.TrimSpace(a.Now), time.Now().UTC().Format(time.RFC3339))
	return &cp
}

// ExpiryStatus classifies an attestation expiry relative to now (UTC date).
// It returns "", "none", "valid" or "expired".
func ExpiryStatus(att *Attestation, now time.Time) string {
	if att == nil || strings.TrimSpace(att.Expires) == "" {
		return "none"
	}
	if now.IsZero() {
		now = time.Now()
	}
	today := now.UTC().Format("2006-01-02")
	if att.Expires < today {
		return "expired"
	}
	return "valid"
}

// IsExpired reports whether the attestation expiry date is before now's UTC date.
func IsExpired(att *Attestation, now time.Time) bool {
	return ExpiryStatus(att, now) == "expired"
}

// ValidateDate checks a YYYY-MM-DD date string.
func ValidateDate(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return fmt.Errorf("empty date (want YYYY-MM-DD)")
	}
	if _, err := time.Parse("2006-01-02", s); err != nil {
		return fmt.Errorf("invalid date %q (want YYYY-MM-DD)", s)
	}
	return nil
}
