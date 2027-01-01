package deploy_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type record struct {
	Type         string `json:"type"`
	State        string `json:"state,omitempty"`
	FromCommit   string `json:"from_commit"`
	ToCommit     string `json:"to_commit"`
	SchemaBefore *int   `json:"schema_before"`
	SchemaAfter  *int   `json:"schema_after"`
}

type decision struct {
	Action  string `json:"action"`
	Migrate bool   `json:"migrate"`
	Payload record `json:"payload"`
}

func deployed(state, from, to string, before, after *int) record {
	return record{Type: "deploy", State: state, FromCommit: from, ToCommit: to, SchemaBefore: before, SchemaAfter: after}
}

func rolledBack(state, from, to string, before, after *int) record {
	return record{Type: "rollback", State: state, FromCommit: from, ToCommit: to, SchemaBefore: before, SchemaAfter: after}
}

// records are newest first, as the GitHub API lists them.
type input struct {
	records       []record
	target        string
	running       string
	versionOutput string
	versionExit   string
	filesVersion  string
	revert        bool
}

func release(t *testing.T, mode string, in input) (decision, string, error) {
	t.Helper()
	records := in.records
	if records == nil {
		records = []record{}
	}
	encoded, err := json.Marshal(records)
	require.NoError(t, err)
	if in.versionExit == "" {
		in.versionExit = "0"
	}

	//nolint:gosec // arguments come from the test
	cmd := exec.Command("sh", "release.sh", mode)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"RECORDS=" + string(encoded),
		"TARGET=" + in.target,
		"RUNNING=" + in.running,
		"VERSION_OUTPUT=" + in.versionOutput,
		"VERSION_EXIT=" + in.versionExit,
		"FILES_VERSION=" + in.filesVersion,
		"REVERT_DATABASE=" + map[bool]string{true: "true", false: "false"}[in.revert],
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return decision{}, stderr.String(), err
	}
	var d decision
	require.NoError(t, json.Unmarshal(out, &d), string(out))

	return d, stderr.String(), nil
}

func TestRelease_Deploy(t *testing.T) {
	t.Run("success - first deploy", func(t *testing.T) {
		d, _, err := release(t, "deploy", input{target: "bbb", versionOutput: "error: no migration", versionExit: "1", filesVersion: "000001"})

		require.NoError(t, err)
		assert.Equal(t, decision{Action: "release", Migrate: true, Payload: record{Type: "deploy", ToCommit: "bbb", SchemaAfter: new(1)}}, d)
	})

	t.Run("success - no new migration", func(t *testing.T) {
		d, _, err := release(t, "deploy", input{
			records: []record{deployed("success", "", "aaa", nil, new(1))},
			target:  "bbb", running: "aaa", versionOutput: "1", filesVersion: "000001",
		})

		require.NoError(t, err)
		assert.False(t, d.Migrate)
		assert.Equal(t, record{Type: "deploy", FromCommit: "aaa", ToCommit: "bbb", SchemaBefore: new(1), SchemaAfter: new(1)}, d.Payload)
	})

	t.Run("success - app down takes from_commit of the last success", func(t *testing.T) {
		d, _, err := release(t, "deploy", input{
			records: []record{deployed("failure", "aaa", "bad", new(1), new(1)), deployed("success", "", "aaa", nil, new(1))},
			target:  "bbb", versionOutput: "1", filesVersion: "000001",
		})

		require.NoError(t, err)
		assert.Equal(t, "aaa", d.Payload.FromCommit)
	})

	t.Run("success - schema_before ignores a failed release that migrated", func(t *testing.T) {
		d, _, err := release(t, "deploy", input{
			records: []record{deployed("failure", "aaa", "bad", new(1), new(2)), deployed("success", "", "aaa", nil, new(1))},
			target:  "bbb", running: "aaa", versionOutput: "2", filesVersion: "000002",
		})

		require.NoError(t, err)
		assert.False(t, d.Migrate)
		assert.Equal(t, new(1), d.Payload.SchemaBefore)
		assert.Equal(t, new(2), d.Payload.SchemaAfter)
	})

	t.Run("success - target already running creates no record", func(t *testing.T) {
		d, _, err := release(t, "deploy", input{target: "bbb", running: "bbb", versionOutput: "1", filesVersion: "000001"})

		require.NoError(t, err)
		assert.Equal(t, "none", d.Action)
	})

	t.Run("error - dirty database", func(t *testing.T) {
		_, stderr, err := release(t, "deploy", input{target: "bbb", versionOutput: "2 (dirty)", filesVersion: "000002"})

		assert.Error(t, err)
		assert.Contains(t, stderr, "dirty")
	})

	t.Run("error - version cannot be read", func(t *testing.T) {
		_, stderr, err := release(t, "deploy", input{target: "bbb", versionOutput: "error: dial tcp: timeout", versionExit: "1", filesVersion: "000001"})

		assert.Error(t, err)
		assert.Contains(t, stderr, "dial tcp")
	})

	t.Run("error - a failed query that mentions dirty is not a dirty database", func(t *testing.T) {
		_, stderr, err := release(t, "deploy", input{
			target: "bbb", versionExit: "1", filesVersion: "000001",
			versionOutput: `error: pq: permission denied for table schema_migrations in line 0: SELECT version, dirty FROM "public"."schema_migrations" LIMIT 1`,
		})

		assert.Error(t, err)
		assert.Contains(t, stderr, "cannot read the schema version")
		assert.NotContains(t, stderr, "database is dirty")
	})

	t.Run("error - migration files are behind the database", func(t *testing.T) {
		_, stderr, err := release(t, "deploy", input{target: "bbb", versionOutput: "2", filesVersion: "000001"})

		assert.Error(t, err)
		assert.Contains(t, stderr, "behind")
	})
}

func TestRelease_Rollback(t *testing.T) {
	history := []record{deployed("success", "aaa", "bbb", new(1), new(2)), deployed("success", "", "aaa", nil, new(1))}

	t.Run("success - image only keeps the schema", func(t *testing.T) {
		d, _, err := release(t, "rollback", input{records: history, running: "bbb", versionOutput: "2"})

		require.NoError(t, err)
		assert.Equal(t, decision{Action: "release", Payload: record{Type: "rollback", FromCommit: "bbb", ToCommit: "aaa", SchemaBefore: new(2), SchemaAfter: new(2)}}, d)
	})

	t.Run("success - reverts the database", func(t *testing.T) {
		d, _, err := release(t, "rollback", input{records: history, running: "bbb", versionOutput: "2", revert: true})

		require.NoError(t, err)
		assert.True(t, d.Migrate)
		assert.Equal(t, new(1), d.Payload.SchemaAfter)
	})

	t.Run("success - undoes a failed deploy with the app down", func(t *testing.T) {
		d, _, err := release(t, "rollback", input{
			records: []record{deployed("failure", "aaa", "bbb", new(1), new(2))},
			running: "", versionOutput: "2", revert: true,
		})

		require.NoError(t, err)
		assert.Equal(t, "aaa", d.Payload.ToCommit)
		assert.True(t, d.Migrate)
	})

	t.Run("success - failed deploy that never migrated has nothing to revert", func(t *testing.T) {
		d, _, err := release(t, "rollback", input{
			records: []record{deployed("failure", "aaa", "bbb", new(1), new(2))},
			running: "aaa", versionOutput: "1", revert: true,
		})

		require.NoError(t, err)
		assert.False(t, d.Migrate)
	})

	t.Run("success - repeats a failed rollback", func(t *testing.T) {
		d, _, err := release(t, "rollback", input{
			records: append([]record{rolledBack("failure", "bbb", "aaa", new(2), new(1))}, history...),
			running: "aaa", versionOutput: "2", revert: true,
		})

		require.NoError(t, err)
		assert.True(t, d.Migrate)
		assert.Equal(t, "bbb", d.Payload.FromCommit)
		assert.Equal(t, "aaa", d.Payload.ToCommit)
	})

	for name, tc := range map[string]struct {
		in   input
		want string
	}{
		"error - no release": {input{versionOutput: "1"}, "no release"},
		"error - first deploy has no previous version": {
			input{records: []record{deployed("success", "", "aaa", nil, new(1))}, running: "aaa", versionOutput: "1"},
			"no previous version",
		},
		"error - already rolled back": {
			input{records: append([]record{rolledBack("success", "bbb", "aaa", new(2), new(2))}, history...), running: "aaa", versionOutput: "2"},
			"already rolled back",
		},
		"error - another commit is running": {
			input{records: history, running: "zzz", versionOutput: "2"},
			"neither",
		},
		"error - release did not change the schema": {
			input{records: []record{deployed("success", "aaa", "bbb", new(1), new(1))}, running: "bbb", versionOutput: "1", revert: true},
			"did not change",
		},
		"error - no previous schema": {
			input{records: []record{deployed("failure", "aaa", "bbb", nil, new(1))}, versionOutput: "1", revert: true},
			"no previous schema",
		},
		"error - dirty database": {
			input{records: history, running: "bbb", versionOutput: "2 (dirty)", revert: true},
			"dirty",
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, stderr, err := release(t, "rollback", tc.in)

			assert.Error(t, err)
			assert.Contains(t, stderr, tc.want)
		})
	}
}
