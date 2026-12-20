package awid

import (
	"errors"
	"strings"
	"time"
	"unicode/utf8"
)

// parseTeamKeyActTimestamp reads a signed team key act's timestamp as the SDK
// does (awid/utc_timestamps.py parse_zoned_timestamp with
// ZonedTimestampProfile.SIGNED_TEAM_KEY_ACT): every "Z" is read as "+00:00",
// the result is read by CPython 3.12's datetime.fromisoformat
// (Modules/_datetimemodule.c), and it must carry a zone. Nothing around the
// value is trimmed. The signed bytes are never changed: this only reads them.
// The result is the instant named, in its own offset when the offset is a
// whole number of seconds.
// test-vectors/trust/team-key-act-timestamp-v1.json holds the cases both
// readers agree on.
func parseTeamKeyActTimestamp(value string) (time.Time, error) {
	return readZonedISOFormat(strings.ReplaceAll(value, "Z", "+00:00"))
}

var errZonedISOFormat = errors.New("timestamp must be an ISO 8601 date and time with a timezone")

// readZonedISOFormat is CPython 3.12's C datetime.fromisoformat over the
// UTF-8 bytes of s, for the values that name a zone; every other value is
// refused, as the profile refuses it. Its quirks are kept: a NUL byte reads
// as the end of the string, as the C reader's terminator checks do, the
// date-time separator is any one character, and text after a time's last
// field is ignored once a zone follows it. s holds no "Z": the profile reads
// each as "+00:00" first.
func readZonedISOFormat(s string) (time.Time, error) {
	if utf8.RuneCountInString(s) < 7 {
		return time.Time{}, errZonedISOFormat
	}
	r := isoReader(s)
	separator := r.separator()
	if separator < 0 || len(s) <= separator {
		return time.Time{}, errZonedISOFormat
	}
	year, month, day, ok := r.date(separator)
	if !ok {
		return time.Time{}, errZonedISOFormat
	}
	_, width := utf8.DecodeRuneInString(s[separator:])
	clock, offset, ok := isoReader(s[separator+width:]).zonedTime()
	if !ok || !isoDateValid(year, month, day) || clock.hour > 23 || clock.minute > 59 || clock.second > 59 {
		return time.Time{}, errZonedISOFormat
	}
	if offset <= -24*time.Hour || offset >= 24*time.Hour {
		return time.Time{}, errZonedISOFormat
	}
	local := time.Date(year, time.Month(month), day, clock.hour, clock.minute, clock.second, clock.microsecond*1000, time.UTC)
	instant := local.Add(-offset)
	if offset%time.Second == 0 {
		return instant.In(time.FixedZone("", int(offset/time.Second))), nil
	}
	return instant, nil
}

// isoReader is the bytes the C reader walks; past its end it reads NUL.
type isoReader string

func (r isoReader) at(i int) byte {
	if i < 0 || i >= len(r) {
		return 0
	}
	return r[i]
}

func isoDigit(c byte) bool { return c >= '0' && c <= '9' }

// digits is parse_digits: exactly n ASCII digits from i.
func (r isoReader) digits(i, n int) (value, next int, ok bool) {
	for k := 0; k < n; k++ {
		c := r.at(i + k)
		if !isoDigit(c) {
			return 0, i, false
		}
		value = value*10 + int(c-'0')
	}
	return value, i + n, true
}

// separator is _find_isoformat_datetime_separator: where the date ends, from
// the shape of its first bytes; -1 for a shape no date has.
func (r isoReader) separator() int {
	n := len(r)
	if n == 7 {
		return 7
	}
	if r.at(4) == '-' {
		if r.at(5) != 'W' {
			return 10
		}
		if n < 8 {
			return -1
		}
		if n > 8 && r.at(8) == '-' {
			if n == 9 {
				return -1
			}
			if n > 10 && isoDigit(r.at(10)) {
				return 8
			}
			return 10
		}
		return 8
	}
	if r.at(4) != 'W' {
		return 8
	}
	idx := 7
	for idx < n && isoDigit(r.at(idx)) {
		idx++
	}
	if idx < 9 {
		return idx
	}
	if idx%2 == 0 {
		return 7
	}
	return 8
}

// date is parse_isoformat_date over the first n bytes: a calendar date, or
// an ISO week date converted to one. Ranges are checked by the caller.
func (r isoReader) date(n int) (year, month, day int, ok bool) {
	year, p, ok := r.digits(0, 4)
	if !ok {
		return 0, 0, 0, false
	}
	dashed := r.at(p) == '-'
	if dashed {
		p++
	}
	if r.at(p) == 'W' {
		week, p, ok := r.digits(p+1, 2)
		if !ok {
			return 0, 0, 0, false
		}
		weekday := 1
		if p < n {
			if dashed {
				if r.at(p) != '-' {
					return 0, 0, 0, false
				}
				p++
			}
			if weekday, _, ok = r.digits(p, 1); !ok {
				return 0, 0, 0, false
			}
		}
		return isoWeekDate(year, week, weekday)
	}
	if month, p, ok = r.digits(p, 2); !ok {
		return 0, 0, 0, false
	}
	if dashed {
		if r.at(p) != '-' {
			return 0, 0, 0, false
		}
		p++
	}
	if day, _, ok = r.digits(p, 2); !ok {
		return 0, 0, 0, false
	}
	return year, month, day, true
}

// isoWeekDate is iso_to_ymd: year's ISO week and weekday as a calendar date.
func isoWeekDate(year, week, weekday int) (int, int, int, bool) {
	if year < 1 || year > 9999 {
		return 0, 0, 0, false
	}
	if week <= 0 || week >= 53 {
		jan1 := time.Date(year, time.January, 1, 0, 0, 0, 0, time.UTC).Weekday()
		leap := year%4 == 0 && (year%100 != 0 || year%400 == 0)
		if week != 53 || !(jan1 == time.Thursday || (jan1 == time.Wednesday && leap)) {
			return 0, 0, 0, false
		}
	}
	if weekday <= 0 || weekday >= 8 {
		return 0, 0, 0, false
	}
	jan4 := time.Date(year, time.January, 4, 0, 0, 0, 0, time.UTC)
	monday := jan4.AddDate(0, 0, -((int(jan4.Weekday()) + 6) % 7))
	d := monday.AddDate(0, 0, (week-1)*7+weekday-1)
	return d.Year(), int(d.Month()), d.Day(), true
}

func isoDateValid(year, month, day int) bool {
	if year < 1 || year > 9999 || month < 1 || month > 12 || day < 1 {
		return false
	}
	return day <= time.Date(year, time.Month(month)+1, 0, 0, 0, 0, 0, time.UTC).Day()
}

type isoClock struct{ hour, minute, second, microsecond int }

// clock is parse_hh_mm_ss_ff over [0, end): HH[:?MM[:?SS]][{.,}f+]. more
// reports text after the last field, as the C reader's nonzero success does.
func (r isoReader) clock(end int) (c isoClock, more, ok bool) {
	fields := []*int{&c.hour, &c.minute, &c.second}
	p := 0
	separated := true
	for i := range fields {
		var value int
		if value, p, ok = r.digits(p, 2); !ok {
			return isoClock{}, false, false
		}
		*fields[i] = value
		next := r.at(p)
		p++
		if i == 0 {
			separated = next == ':'
		}
		if p >= end {
			return c, next != 0, true
		}
		if separated && next == ':' {
			continue
		}
		if next == '.' || next == ',' {
			break
		}
		if separated {
			return isoClock{}, false, false
		}
		p--
	}
	take := end - p
	if take > 6 {
		take = 6
	}
	fraction, p, ok := r.digits(p, take)
	if !ok {
		return isoClock{}, false, false
	}
	for i := take; i < 6; i++ {
		fraction *= 10
	}
	c.microsecond = fraction
	for isoDigit(r.at(p)) {
		p++
	}
	return c, r.at(p) != 0, true
}

// zonedTime is parse_isoformat_time for a time that names a zone: a clock,
// then the zone from the first "+" or "-" on, its offset with the sign
// applied. A time without a zone is refused.
func (r isoReader) zonedTime() (c isoClock, offset time.Duration, ok bool) {
	zone := 0
	for zone < len(r) && r[zone] != '+' && r[zone] != '-' {
		zone++
	}
	if zone >= len(r) {
		return isoClock{}, 0, false
	}
	// The clock is read over the whole string, bounded by the zone: the byte
	// it reads at the bound is the zone's sign, so any text left before it is
	// ignored.
	if c, _, ok = r.clock(zone); !ok {
		return isoClock{}, 0, false
	}
	z, more, ok := isoReader(r[zone+1:]).clock(len(r) - zone - 1)
	if !ok || more {
		return isoClock{}, 0, false
	}
	// A zone of no whole seconds is UTC, whatever its fraction
	// (tzinfo_from_isoformat_results).
	seconds := time.Duration(z.hour)*time.Hour + time.Duration(z.minute)*time.Minute + time.Duration(z.second)*time.Second
	if seconds == 0 {
		return c, 0, true
	}
	sign := time.Duration(1)
	if r[zone] == '-' {
		sign = -1
	}
	return c, sign * (seconds + time.Duration(z.microsecond)*time.Microsecond), true
}
