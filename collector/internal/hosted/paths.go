package hosted

import (
	"strconv"
	"strings"

	"github.com/jwaldrip/stoop/collector/internal/identity"
)

type reportRoute struct {
	Owner, Repo  string
	Run, Attempt int64
	JSON         bool
	Redirect     string
}

func reservedOwner(owner string) bool {
	switch strings.ToLower(owner) {
	case "auth", "v1", "github":
		return true
	}
	return false
}

func reportPath(owner, repo string, run, attempt int64) string {
	prefix := "/"
	if reservedOwner(owner) {
		prefix = "/github/"
	}
	path := prefix + owner + "/" + repo
	if run > 0 {
		path += "/runs/" + strconv.FormatInt(run, 10) + "/attempts/" + strconv.FormatInt(attempt, 10)
	}
	return path
}

func parseReport(path string) (reportRoute, bool) {
	var route reportRoute
	if !strings.HasPrefix(path, "/") || strings.HasSuffix(path, "/") {
		return route, false
	}
	parts := strings.Split(path[1:], "/")
	if len(parts) == 0 || strings.EqualFold(parts[0], "auth") || strings.EqualFold(parts[0], "v1") {
		return route, false
	}
	prefixed := strings.EqualFold(parts[0], "github")
	if prefixed {
		parts = parts[1:]
	}
	parsePage := func(p []string) (reportRoute, bool) {
		var r reportRoute
		if len(p) != 2 && len(p) != 6 {
			return r, false
		}
		r.Owner, r.Repo = p[0], p[1]
		if _, err := identity.RepositoryProject(r.Owner + "/" + r.Repo); err != nil {
			return reportRoute{}, false
		}
		if len(p) == 6 {
			if p[2] != "runs" || p[4] != "attempts" {
				return reportRoute{}, false
			}
			for _, value := range []string{p[3], p[5]} {
				if value == "" || strings.Trim(value, "0123456789") != "" {
					return reportRoute{}, false
				}
			}
			var err error
			r.Run, err = strconv.ParseInt(p[3], 10, 64)
			if err != nil || r.Run <= 0 {
				return reportRoute{}, false
			}
			r.Attempt, err = strconv.ParseInt(p[5], 10, 64)
			if err != nil || r.Attempt <= 0 {
				return reportRoute{}, false
			}
		}
		return r, true
	}
	route, ok := parsePage(parts)
	if !ok && len(parts) > 0 && parts[len(parts)-1] == "data.json" {
		route, ok = parsePage(parts[:len(parts)-1])
		route.JSON = ok
	}
	if !ok {
		return reportRoute{}, false
	}
	if prefixed && !reservedOwner(route.Owner) {
		route.Redirect = reportPath(route.Owner, route.Repo, route.Run, route.Attempt)
		if route.JSON {
			route.Redirect += "/data.json"
		}
	}
	return route, true
}

func validReturn(path string) bool {
	route, ok := parseReport(path)
	return ok && !route.JSON && route.Redirect == ""
}
