package badge

import (
	_ "embed"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

//go:embed template.svg
var template string
var ErrInvalid = errors.New("invalid badge input")

func width(s string) (int, error) {
	total := 0
	for _, c := range []byte(s) {
		var w int
		switch c {
		case ' ':
			w = 39
		case ',':
			w = 41
		case '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'h', 'n', 'u':
			w = 70
		case 'a', 'o':
			w = 67
		case 'c', 's':
			w = 58
		case 'd', 'g', 'p':
			w = 69
		case 'e', 'k', 'v', 'y':
			w = 66
		case 'i', 'l':
			w = 31
		case 'm':
			w = 107
		case 'r':
			w = 47
		case 't':
			w = 44
		default:
			return 0, ErrInvalid
		}
		total += w
	}
	return total, nil
}

func text(kind string, net *int64) (label, value, long string, saving bool, err error) {
	subject := ""
	switch kind {
	case "ci":
		label = "stoop"
		subject = "this project's GitHub Actions jobs"
	case "local":
		label = "stoop local"
		subject = "local skips"
	default:
		err = ErrInvalid
		return
	}
	if net == nil {
		if kind == "ci" {
			value = "no reports yet"
			long = "stoop: no reports from this project yet"
		} else {
			value = "no checks yet"
			long = "stoop local: no checks recorded yet"
		}
		return
	}
	if *net <= 0 {
		value = "no net saving, 30d"
		long = fmt.Sprintf("%s: no net time saved by %s in the last 30 days", label, subject)
		return
	}
	saving = true
	if *net < 60_000 {
		value = "under 1m saved, 30d"
		long = fmt.Sprintf("%s: %s saved under 1 minute net in the last 30 days", label, subject)
		return
	}
	minutes := *net / 60_000
	hours := minutes / 60
	minutes %= 60
	var short, full strings.Builder
	if hours > 0 {
		fmt.Fprintf(&short, "%dh", hours)
		fmt.Fprintf(&full, "%d hour", hours)
		if hours != 1 {
			full.WriteByte('s')
		}
	}
	if minutes > 0 {
		if hours > 0 {
			short.WriteByte(' ')
			full.WriteByte(' ')
		}
		fmt.Fprintf(&short, "%dm", minutes)
		fmt.Fprintf(&full, "%d minute", minutes)
		if minutes != 1 {
			full.WriteByte('s')
		}
	}
	value = short.String() + " saved, 30d"
	long = fmt.Sprintf("%s: %s saved %s net in the last 30 days", label, subject, full.String())
	return
}

func SVG(kind string, netMS *int64) ([]byte, error) {
	label, value, long, saving, err := text(kind, netMS)
	if err != nil {
		return nil, err
	}
	for _, s := range []string{label, value, long} {
		for _, c := range []byte(s) {
			if c < 32 || c > 126 || c == '<' || c == '>' || c == '&' || c == '"' {
				return nil, ErrInvalid
			}
		}
	}
	lt, err := width(label)
	if err != nil {
		return nil, err
	}
	vt, err := width(value)
	if err != nil {
		return nil, err
	}
	lw := (lt + 9) / 10
	vw := (vt + 9) / 10
	seam := 26 + lw
	w := seam + 23 + vw
	fill := "#4b5868"
	if saving {
		fill = "#1f7a4d"
	}
	var out strings.Builder
	out.Grow(len(template) + len(long)*2 + len(value) + 128)
	remaining := template
	for {
		start := strings.Index(remaining, "{{")
		if start < 0 {
			out.WriteString(remaining)
			break
		}
		out.WriteString(remaining[:start])
		remaining = remaining[start+2:]
		end := strings.Index(remaining, "}}")
		if end < 0 {
			return nil, ErrInvalid
		}
		name := remaining[:end]
		switch name {
		case "LONG":
			out.WriteString(long)
		case "LABEL":
			out.WriteString(label)
		case "VALUE":
			out.WriteString(value)
		case "VFILL":
			out.WriteString(fill)
		case "W":
			out.WriteString(strconv.Itoa(w))
		case "LTL":
			fmt.Fprintf(&out, "%d.%d", lt/10, lt%10)
		case "VTL":
			fmt.Fprintf(&out, "%d.%d", vt/10, vt%10)
		case "S":
			out.WriteString(strconv.Itoa(seam))
		case "SM1":
			out.WriteString(strconv.Itoa(seam - 1))
		case "S2":
			out.WriteString(strconv.Itoa(seam + 2))
		case "S7":
			out.WriteString(strconv.Itoa(seam + 7))
		case "S8":
			out.WriteString(strconv.Itoa(seam + 8))
		case "S10":
			out.WriteString(strconv.Itoa(seam + 10))
		case "VX":
			out.WriteString(strconv.Itoa(seam + 16))
		default:
			return nil, ErrInvalid
		}
		remaining = remaining[end+2:]
	}
	return []byte(out.String()), nil
}
