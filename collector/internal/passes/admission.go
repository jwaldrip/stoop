package passes

// An unlisted tenant admitted by open admission gets these allowances.
const (
	openQuota             int64 = 1 << 30 // Upload bytes over ten UTC dates.
	openRequestsPerSecond       = 10
)

// OpenTerms limits the tenants that open admission lets in without listing.
type OpenTerms struct {
	Listed     map[string]*int64
	DailyBytes int64 // Upload bytes all unlisted tenants share per UTC date.
}

func (o *OpenTerms) covers(tenant string) bool {
	if o == nil {
		return false
	}
	_, listed := o.Listed[tenant]
	return !listed
}

// terms returns the upload allowance of an admitted tenant.
func (h *Handler) terms(tenant string) (*int64, bool) {
	if h.Deny[tenant] {
		return nil, false
	}
	if quota, listed := h.Allowlist[tenant]; listed {
		return quota, true
	}
	if !h.Open {
		return nil, false
	}
	quota := openQuota
	return &quota, true
}
