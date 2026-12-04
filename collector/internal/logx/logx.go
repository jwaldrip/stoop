package logx

import (
	"fmt"
	"io"
	"sync/atomic"
)

type Event uint8

const (
	AcceptedCI Event = iota
	AcceptedDeveloper
	IgnoredCI
	IgnoredDeveloper
	Invalid
	Limited
	Unavailable
	Panicked
	Unauthenticated
	Refused
	Rendered
	eventCount
)

type Counters struct{ values [eventCount]atomic.Uint64 }

func (c *Counters) Inc(event Event) {
	if event < eventCount {
		c.values[event].Add(1)
	}
}

// Flush emits aggregate counters only; request values and errors are never accepted.
func (c *Counters) Flush(w io.Writer) {
	fmt.Fprintf(w, "accepted_ci=%d accepted_developer=%d ignored_ci=%d ignored_developer=%d invalid=%d limited=%d unavailable=%d panicked=%d rendered=%d unauthenticated=%d refused=%d\n",
		c.values[AcceptedCI].Swap(0), c.values[AcceptedDeveloper].Swap(0), c.values[IgnoredCI].Swap(0), c.values[IgnoredDeveloper].Swap(0), c.values[Invalid].Swap(0), c.values[Limited].Swap(0), c.values[Unavailable].Swap(0), c.values[Panicked].Swap(0), c.values[Rendered].Swap(0), c.values[Unauthenticated].Swap(0), c.values[Refused].Swap(0))
}
