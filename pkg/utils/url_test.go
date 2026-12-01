package utils

import "testing"

func TestRepoFromPath(t *testing.T) {
	repositories := []string{
		"org/ns/comp",
		"example-org/example-team/example-project/example-image",
	}
	operations := []string{"manifests", "blobs", "tags", "referrers"}
	for _, repository := range repositories {
		for _, operation := range operations {
			t.Run(repository+"/"+operation, func(t *testing.T) {
				got := RepoFromPath("/v2/" + repository + "/" + operation + "/latest")
				if got != repository {
					t.Errorf("Expected repo %s, but got %s", repository, got)
				}
			})
		}
	}
}

func TestRepoFromPathRejectsUnscopedPaths(t *testing.T) {
	paths := []string{
		"/v2/",
		"/v2/org/manifests/latest",
		"/v2/org/ns/manifests/latest",
		"/v2/org/ns/comp/extra/deeper/manifests/latest",
		"/v2/org/ns/../manifests/latest",
		"/v2/./ns/comp/manifests/latest",
		"/v2/org/./comp/manifests/latest",
		"/v2/org/ns/./manifests/latest",
		"/v2/org/ns/comp/./manifests/latest",
		"/v2/org/ns/comp/../manifests/latest",
		"/v2/org/ns/comp/manifests/.",
		"/v2/org/ns/comp/manifests/..",
		"/v2/org/ns/comp/manifests/../../other/manifests/latest",
		"/v2/org/ns/comp/manifests/latest/extra",
		"/v2/org/ns/comp/blobs/",
		"prefix/v2/org/ns/comp/manifests/latest",
		"/v2/org/ns/comp/unknown/latest",
	}
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			if got := RepoFromPath(path); got != "" {
				t.Errorf("RepoFromPath(%q) = %q, want empty", path, got)
			}
		})
	}
}
