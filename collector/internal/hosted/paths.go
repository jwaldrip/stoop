package hosted

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/jwaldrip/stoop/collector/internal/ciauth"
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

// projectRoute names the report of a project outside GitHub. GitHub names
// cannot start with a dash, so the /-/ prefix never shadows a repository.
type projectRoute struct {
	Provider ciauth.Provider
	// GitLab projects are named by instance and path.
	Host, Path string
	// CircleCI, Buildkite and Bitbucket projects are named by the IDs their
	// tokens carry, and a CircleCI one also by the source it builds.
	Org, Project, Source string
	Run                  string
	JSON                 bool
}

var (
	hostPattern    = regexp.MustCompile(`^[a-z0-9.-]+(:[0-9]+)?$`)
	segmentPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)
	uuidPattern    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	runNumber      = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
)

// validProjectPath accepts a GitLab namespace and project path.
func validProjectPath(path string) bool {
	if len(path) > 512 || !strings.Contains(path, "/") {
		return false
	}
	for segment := range strings.SplitSeq(path, "/") {
		if !segmentPattern.MatchString(segment) {
			return false
		}
	}
	return true
}

func validProjectRunKey(key string) bool {
	return runNumber.MatchString(key) || uuidPattern.MatchString(key)
}

func (r projectRoute) path() string {
	base := r.basePath()
	if r.Run != "" {
		return base + "/-/runs/" + r.Run
	}
	return base
}

func (r projectRoute) basePath() string {
	if r.Provider == ciauth.GitLab {
		return "/-/gitlab/" + r.Host + "/" + r.Path
	}
	path := "/-/" + string(r.Provider) + "/" + r.Org + "/" + r.Project
	if r.Source != "" {
		path += "/" + r.Source
	}
	return path
}

// tenant is the key of a CircleCI, Buildkite or Bitbucket project.
func (r projectRoute) tenant() string {
	if r.Provider == ciauth.CircleCI {
		tenant, _ := ciauth.CircleTenant(r.Org, r.Project, r.Source)
		return tenant
	}
	return string(r.Provider) + ":" + r.Org + ":" + r.Project
}

func parseProject(path string) (projectRoute, bool) {
	var route projectRoute
	rest, ok := strings.CutPrefix(path, "/-/")
	if !ok {
		return route, false
	}
	rest, route.JSON = strings.CutSuffix(rest, "/data.json")
	if base, key, found := strings.Cut(rest, "/-/runs/"); found {
		if !validProjectRunKey(key) {
			return projectRoute{}, false
		}
		rest, route.Run = base, key
	}
	// These paths also round-trip through a login redirect. CircleTenant
	// checks the signed key's alphabet, but not path traversal segments.
	for segment := range strings.SplitSeq(rest, "/") {
		if segment == "." || segment == ".." || segment == "data.json" {
			return projectRoute{}, false
		}
	}
	provider, rest, _ := strings.Cut(rest, "/")
	route.Provider = ciauth.Provider(provider)
	switch route.Provider {
	case ciauth.GitLab:
		route.Host, route.Path, _ = strings.Cut(rest, "/")
		ok = hostPattern.MatchString(route.Host) && validProjectPath(route.Path)
	case ciauth.CircleCI:
		route.Org, rest, _ = strings.Cut(rest, "/")
		route.Project, route.Source, _ = strings.Cut(rest, "/")
		_, ok = ciauth.CircleTenant(route.Org, route.Project, route.Source)
		host, source, _ := strings.Cut(route.Source, "/")
		if host == "github.com" {
			_, err := identity.RepositoryProject(source)
			ok = ok && err == nil
		} else {
			ok = ok && validProjectPath(source)
		}
		ok = ok && len(route.Source) <= 512
	case ciauth.Buildkite, ciauth.Bitbucket:
		route.Org, route.Project, _ = strings.Cut(rest, "/")
		ok = uuidPattern.MatchString(route.Org) && uuidPattern.MatchString(route.Project)
	default:
		ok = false
	}
	if !ok {
		return projectRoute{}, false
	}
	return route, true
}
