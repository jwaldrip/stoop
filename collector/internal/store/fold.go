package store

import (
	"context"
	"time"

	"github.com/jwaldrip/stoop/collector/internal/schema"
)

func ValidDate(day string) bool {
	d, err := time.Parse("2006-01-02", day)
	return err == nil && d.Format("2006-01-02") == day
}

func ValidRange(from, to string) bool {
	if !ValidDate(from) || !ValidDate(to) {
		return false
	}
	a, _ := time.Parse("2006-01-02", from)
	b, _ := time.Parse("2006-01-02", to)
	return !b.Before(a) && b.Sub(a) < 30*24*time.Hour
}

func next(day string) (string, error) {
	if !ValidDate(day) {
		return "", ErrBadDoc
	}
	d, _ := time.Parse("2006-01-02", day)
	return d.AddDate(0, 0, 1).Format("2006-01-02"), nil
}

func sum(a, b int64) (int64, error) {
	const max = int64(^uint64(0) >> 1)
	if a < 0 || b < 0 || a > max-b {
		return 0, ErrBadDoc
	}
	return a + b, nil
}

func addCounters(a *schema.Counters, b schema.Counters) error {
	targets := []*int64{&a.Checks, &a.Skipped, &a.SkippedUnknown, &a.SavedMS, &a.OverheadMS, &a.InputsChecked}
	values := []int64{b.Checks, b.Skipped, b.SkippedUnknown, b.SavedMS, b.OverheadMS, b.InputsChecked}
	for i := range targets {
		n, err := sum(*targets[i], values[i])
		if err != nil {
			return err
		}
		*targets[i] = n
	}
	if b.LargestSavedMS < 0 || b.LongestUnchangedS < 0 {
		return ErrBadDoc
	}
	if b.LargestSavedMS > a.LargestSavedMS {
		a.LargestSavedMS = b.LargestSavedMS
	}
	if b.LongestUnchangedS > a.LongestUnchangedS {
		a.LongestUnchangedS = b.LongestUnchangedS
	}
	return nil
}

func validCounters(c schema.Counters) bool {
	return c.Checks >= 0 && c.Skipped >= 0 && c.Skipped <= c.Checks && c.SkippedUnknown >= 0 && c.SkippedUnknown <= c.Skipped && c.SavedMS >= 0 && c.OverheadMS >= 0 && c.LargestSavedMS >= 0 && c.LargestSavedMS <= c.SavedMS && c.LongestUnchangedS >= 0 && c.InputsChecked >= 0 && (c.SavedMS == 0 || c.Skipped > c.SkippedUnknown)
}

func ValidTimed(t Timed, a Agg) bool {
	return t.Jobs >= 0 && t.Jobs <= a.Jobs && t.Checks >= t.Jobs && t.Checks <= a.Counters.Checks &&
		t.SavedMS >= 0 && t.SavedMS <= a.Counters.SavedMS && t.OverheadMS >= 0 && t.OverheadMS <= a.Counters.OverheadMS &&
		t.BaselineMS >= t.SavedMS && (t.Jobs != 0 || t == (Timed{})) && ValidWork(t.Work, t)
}

func ValidWork(w Work, t Timed) bool {
	return w.Jobs >= 0 && w.Jobs <= t.Jobs && w.BaselineMS >= 0 && w.BaselineMS <= t.BaselineMS &&
		w.WorkMS >= 0 && w.WorkMS <= w.BaselineMS && (w.Jobs != 0 || w == (Work{}))
}

func AddTimed(a *Timed, b Timed) error {
	targets := []*int64{&a.Jobs, &a.Checks, &a.SavedMS, &a.OverheadMS, &a.BaselineMS, &a.Work.Jobs, &a.Work.BaselineMS, &a.Work.WorkMS}
	values := []int64{b.Jobs, b.Checks, b.SavedMS, b.OverheadMS, b.BaselineMS, b.Work.Jobs, b.Work.BaselineMS, b.Work.WorkMS}
	for i := range targets {
		n, err := sum(*targets[i], values[i])
		if err != nil {
			return err
		}
		*targets[i] = n
	}
	return nil
}

func validDay(d Day) bool {
	return ValidDate(d.Date) && d.CI.Jobs >= 0 && d.CI.JobsSkipping >= 0 && d.CI.JobsSkipping <= d.CI.Jobs && validCounters(d.CI.Counters) && validCounters(d.Dev) && ValidTimed(d.CI.Timed, d.CI)
}

const maxSafeInteger int64 = 9_007_199_254_740_991

// ValidCheckpointFields checks the stored shape before launch metadata is read.
func ValidCheckpointFields(cp Checkpoint) bool {
	return cp.Folded >= 0 && cp.Unverified >= 0 && cp.Unverified <= maxSafeInteger &&
		((cp.Unverified == 0 && cp.UnverifiedThrough == "") ||
			(cp.Unverified > 0 && ValidDate(cp.UnverifiedThrough) && cp.UnverifiedThrough <= cp.Through)) &&
		validDay(Day{Date: cp.Through, CI: cp.CI, Dev: cp.Dev})
}

// EarliestLaunch returns the first launch across both sources.
func EarliestLaunch(ci, dev string) (string, error) {
	if (ci != "" && !ValidDate(ci)) || (dev != "" && !ValidDate(dev)) {
		return "", ErrBadDoc
	}
	if ci == "" || (dev != "" && dev < ci) {
		return dev, nil
	}
	return ci, nil
}

// ValidCheckpoint includes the launch-window bound on disclosure counts.
func ValidCheckpoint(cp Checkpoint, launch string) bool {
	if !ValidCheckpointFields(cp) {
		return false
	}
	if cp.Unverified == 0 {
		return launch == "" || ValidDate(launch)
	}
	if !ValidDate(launch) || launch > cp.UnverifiedThrough {
		return false
	}
	first, _ := time.Parse("2006-01-02", launch)
	last, _ := time.Parse("2006-01-02", cp.UnverifiedThrough)
	return cp.Unverified <= (last.Unix()-first.Unix())/86400+1
}

func validateCheckpoint(tx Tx, cp Checkpoint) error {
	if !ValidCheckpointFields(cp) {
		return ErrBadDoc
	}
	if cp.Unverified == 0 {
		return nil
	}
	ci, dev, err := tx.Launch()
	if err != nil {
		return err
	}
	launch, err := EarliestLaunch(ci, dev)
	if err != nil || !ValidCheckpoint(cp, launch) {
		return ErrBadDoc
	}
	return nil
}

func addDay(cp *Checkpoint, d Day) (err error) {
	if cp.CI.Jobs, err = sum(cp.CI.Jobs, d.CI.Jobs); err != nil {
		return err
	}
	if cp.CI.JobsSkipping, err = sum(cp.CI.JobsSkipping, d.CI.JobsSkipping); err != nil {
		return err
	}
	if err = addCounters(&cp.CI.Counters, d.CI.Counters); err != nil {
		return err
	}
	if err = AddTimed(&cp.CI.Timed, d.CI.Timed); err != nil {
		return err
	}
	return addCounters(&cp.Dev, d.Dev)
}

// Fold creates a day and advances its cumulative checkpoint in one transaction.
func Fold(ctx context.Context, s Store, d Day) (Checkpoint, error) {
	if !validDay(d) {
		return Checkpoint{}, ErrBadDoc
	}
	var current Checkpoint
	err := s.Update(ctx, func(tx Tx) error {
		cp, exists, err := tx.Checkpoint()
		if err != nil {
			return err
		}
		if exists {
			if err := validateCheckpoint(tx, cp); err != nil {
				return err
			}
		}
		current = cp
		_, dayExists, err := tx.Day(d.Date)
		if err != nil {
			return err
		}
		if exists && d.Date <= cp.Through {
			return ErrExists
		}
		if !exists {
			return ErrOutOfOrder
		}
		expected, err := next(cp.Through)
		if err != nil {
			return err
		}
		if d.Date != expected {
			return ErrOutOfOrder
		}
		if dayExists {
			return ErrBadDoc
		}
		cp.Through = d.Date
		cp.Folded, err = sum(cp.Folded, 1)
		if err != nil {
			return err
		}
		if err = addDay(&cp, d); err != nil {
			return err
		}
		if err = tx.PutDay(d); err != nil {
			return err
		}
		if err = tx.PutCheckpoint(cp); err != nil {
			return err
		}
		current = cp
		return nil
	})
	return current, err
}

// Init creates the checkpoint before the earliest known launch.
func Init(ctx context.Context, s Store, through string) (Checkpoint, error) {
	if !ValidDate(through) {
		return Checkpoint{}, ErrBadDoc
	}
	var current Checkpoint
	err := s.Update(ctx, func(tx Tx) error {
		cp, exists, err := tx.Checkpoint()
		if err != nil {
			return err
		}
		if exists {
			if err := validateCheckpoint(tx, cp); err != nil {
				return err
			}
		}
		current = cp
		if exists {
			return ErrExists
		}
		cp.Through = through
		if err := tx.PutCheckpoint(cp); err != nil {
			return err
		}
		current = cp
		return nil
	})
	return current, err
}

// Advance includes retained late data and records days that may have expired.
func Advance(ctx context.Context, s Store, from string, d Day, late string) (Checkpoint, error) {
	after, err := next(d.Date)
	if err != nil || !ValidDate(from) || !ValidDate(late) || from > after || d.Date > late || !validDay(d) ||
		(from == after && (d.CI != (Agg{}) || d.Dev != (schema.Counters{}))) {
		return Checkpoint{}, ErrBadDoc
	}
	var current Checkpoint
	err = s.Update(ctx, func(tx Tx) error {
		cp, exists, err := tx.Checkpoint()
		if err != nil {
			return err
		}
		if !exists {
			return ErrOutOfOrder
		}
		ci, dev, err := tx.Launch()
		if err != nil {
			return err
		}
		launch, err := EarliestLaunch(ci, dev)
		if err != nil || !ValidCheckpoint(cp, launch) {
			return ErrBadDoc
		}
		if launch != "" && from < launch && (d.CI != (Agg{}) || d.Dev != (schema.Counters{})) {
			return ErrBadDoc
		}
		current = cp
		if d.Date <= cp.Through {
			return ErrExists
		}
		if from <= cp.Through {
			return ErrOutOfOrder
		}
		first, err := next(cp.Through)
		if err != nil {
			return err
		}
		orphan, err := tx.HasDay(first, d.Date)
		if err != nil {
			return err
		}
		if orphan {
			return ErrBadDoc
		}
		countFrom := first
		if launch != "" && countFrom < launch {
			countFrom = launch
		}
		if launch != "" && countFrom <= d.Date {
			begin, _ := time.Parse("2006-01-02", countFrom)
			end, _ := time.Parse("2006-01-02", d.Date)
			days := (end.Unix()-begin.Unix())/86400 + 1
			if cp.Unverified > maxSafeInteger-days {
				return ErrBadDoc
			}
			cp.Unverified += days
			cp.UnverifiedThrough = d.Date
		} else if d.CI != (Agg{}) || d.Dev != (schema.Counters{}) {
			return ErrBadDoc
		}
		if err = addDay(&cp, d); err != nil {
			return err
		}
		cp.Through = d.Date
		if err = tx.PutCheckpoint(cp); err != nil {
			return err
		}
		current = cp
		return nil
	})
	return current, err
}
