package utils

import (
	"regexp"
	"strings"
)

// registryPath is the only repository path this proxy authorizes.
// It is anchored and segment-bounded: exactly three or four repository segments
// followed by /(manifests|blobs|tags|referrers)/<reference>.
// A greedy match would treat later path segments as part of the repository while the
// original path is forwarded upstream.
var registryPath = regexp.MustCompile(`^/v2/([^/]+)/([^/]+)/([^/]+)(?:/([^/]+))?/(manifests|blobs|tags|referrers)/([^/]+)$`)

// RepoFromPath returns the repository for a registry API path that matches registryPath.
// Requests that do not match return an empty string and must be rejected.
func RepoFromPath(path string) string {
	match := registryPath.FindStringSubmatch(path)
	if len(match) != 7 {
		return ""
	}

	repositorySegments := []string{match[1], match[2], match[3]}
	if match[4] != "" {
		repositorySegments = append(repositorySegments, match[4])
	}

	for _, segment := range repositorySegments {
		if !validPathSegment(segment) {
			return ""
		}
	}
	if !validPathSegment(match[6]) {
		return ""
	}

	return strings.Join(repositorySegments, "/")
}

func validPathSegment(segment string) bool {
	return segment != "." && segment != ".."
}
