// Package duration decomposes whole minutes for human-readable displays.
package duration

// Part is a nonzero duration component and its abbreviated and singular units.
type Part struct {
	Value      int64
	Unit, Word string
}

// Parts decomposes a nonnegative number of whole minutes into descending units.
// Zero is represented as a single zero-minute part.
func Parts(minutes int64) []Part {
	units := [...]struct {
		minutes    int64
		unit, word string
	}{
		{365 * 24 * 60, "y", "year"},
		{7 * 24 * 60, "w", "week"},
		{24 * 60, "d", "day"},
		{60, "h", "hour"},
		{1, "m", "minute"},
	}
	parts := make([]Part, 0, len(units))
	for _, unit := range units {
		if value := minutes / unit.minutes; value > 0 {
			parts = append(parts, Part{Value: value, Unit: unit.unit, Word: unit.word})
			minutes %= unit.minutes
		}
	}
	if len(parts) == 0 {
		return append(parts, Part{Unit: "m", Word: "minute"})
	}
	return parts
}
