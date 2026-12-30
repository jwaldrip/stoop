package passes

import "strings"

// An unlisted tenant admitted by open admission gets these allowances unless
// configured otherwise.
const (
	openQuota             int64 = 1 << 30 // Upload bytes over ten UTC dates.
	openRequestsPerSecond       = 10
)

// OpenTerms limits the tenants that open admission lets in without listing.
type OpenTerms struct {
	Listed     map[string]*int64
	DailyBytes int64 // Upload bytes all unlisted tenants share per UTC date.
	// RequestsPerSecond applies to each unlisted tenant; 0 keeps the default.
	RequestsPerSecond int
}

func (o *OpenTerms) covers(tenant string) bool {
	if o == nil {
		return false
	}
	_, listed := o.Listed[tenant]
	return !listed
}

// denied reports a tenant on the deny list, either by its key or, for
// CircleCI, by its project whatever source it builds.
func (h *Handler) denied(tenant string) bool {
	if p := strings.SplitN(tenant, ":", 4); len(p) == 4 && p[0] == "circleci" && h.Deny["circleci:"+p[1]+":"+p[2]] {
		return true
	}
	return h.Deny[tenant]
}

// terms returns the upload allowance of an admitted tenant.
func (h *Handler) terms(tenant string) (*int64, bool) {
	if h.denied(tenant) {
		return nil, false
	}
	if quota, listed := h.Allowlist[tenant]; listed {
		return quota, true
	}
	if !h.Open {
		return nil, false
	}
	quota := h.OpenQuota
	if quota == 0 {
		quota = openQuota
	}
	return &quota, true
}
