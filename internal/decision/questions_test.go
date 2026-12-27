package decision

import (
	"maps"
	"slices"
	"testing"
)

func TestQuestionCatalog(t *testing.T) {
	for _, tc := range []struct {
		id     string
		q      Question
		labels []string
	}{
		{"source_relationship", sourceQuestion(), []string{"third_party", "unclear", "upstream"}},
		{"dependency_relationship", dependencyQuestion(), []string{"project_dependency", "unclear", "unrelated"}},
	} {
		if tc.q.Type != "choice" || tc.q.Instructions == "" || !slices.Equal(slices.Sorted(maps.Keys(tc.q.Criteria)), tc.labels) {
			t.Errorf("invalid %s question %+v", tc.id, tc.q)
		}
	}
}
