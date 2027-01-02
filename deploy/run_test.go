package deploy_test

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeDocker runs `migrate` and `psql` against a schema version kept in a file.
const fakeDocker = `#!/bin/sh
case "$*" in
pull*) ;;
*psql*)
	sql=$(cat)
	case $sql in
	*"DROP SCHEMA"*) echo "reset" >>"$FAKE_LOG"; rm -f "$FAKE_SCHEMA" ;;
	*) echo "$sql" >>"$FAKE_LOG" ;;
	esac ;;
*" version")
	if [ -s "$FAKE_SCHEMA" ]; then cat "$FAKE_SCHEMA" >&2; else echo "error: no migration" >&2; exit 1; fi ;;
*" up")
	echo "up" >>"$FAKE_LOG"
	[ -z "$FAKE_UP_FAILS" ] || { echo "2 (dirty)" >"$FAKE_SCHEMA"; exit 1; }
	dir=$(printf '%s' "$*" | sed 's/.*-v \([^:]*\):.*/\1/')
	ls "$dir" | grep up.sql | tail -1 | sed 's/_.*//; s/^0*//' >"$FAKE_SCHEMA" ;;
*" goto "*)
	for version; do :; done
	echo "goto $version" >>"$FAKE_LOG"; echo "$version" >"$FAKE_SCHEMA" ;;
*) echo "fake docker: $*" >&2; exit 1 ;;
esac
`

type environment struct {
	t      *testing.T
	dir    string
	repo   string
	server string
	fake   *fakeServer
}

func newEnvironment(t *testing.T) *environment {
	t.Helper()
	e := &environment{t: t, dir: t.TempDir(), fake: &fakeServer{}}
	e.repo = filepath.Join(e.dir, "repo")

	server := httptest.NewServer(e.fake)
	t.Cleanup(server.Close)
	e.server = server.URL

	require.NoError(t, os.MkdirAll(filepath.Join(e.dir, "bin"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(e.dir, "bin", "docker"), []byte(fakeDocker), 0o700)) //nolint:gosec // the fake has to be executable
	require.NoError(t, os.MkdirAll(filepath.Join(e.repo, "postgres", "migrations"), 0o750))
	e.git("init", "-q")

	return e
}

func (e *environment) git(args ...string) string {
	e.t.Helper()
	//nolint:gosec // arguments come from the test
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"}, args...)...)
	cmd.Dir = e.repo
	out, err := cmd.CombinedOutput()
	require.NoError(e.t, err, string(out))

	return strings.TrimSpace(string(out))
}

// commit adds a commit, with a new migration when number is not empty.
func (e *environment) commit(number string) string {
	e.t.Helper()
	if number != "" {
		name := filepath.Join(e.repo, "postgres", "migrations", number+"_change.up.sql")
		require.NoError(e.t, os.WriteFile(name, []byte("SELECT 1;"), 0o600))
		e.git("add", ".")
	}
	e.git("commit", "-q", "--allow-empty", "-m", "change")

	return e.git("rev-parse", "HEAD")
}

func (e *environment) command(args []string, env ...string) *exec.Cmd {
	e.t.Helper()
	script, err := filepath.Abs("run.sh")
	require.NoError(e.t, err)
	fakes, err := filepath.Abs("testdata")
	require.NoError(e.t, err)

	//nolint:gosec // arguments come from the test
	cmd := exec.Command("sh", append([]string{script}, args...)...)
	cmd.Dir = e.repo
	cmd.Env = append(publishEnv(e.server),
		"PATH="+filepath.Join(e.dir, "bin")+":"+fakes+":"+os.Getenv("PATH"),
		"TMPDIR="+e.dir,
		"GITHUB_REPOSITORY=me/app",
		"MIGRATE_DATABASE_URL=postgres://owner@db/app",
		"FAKE_GH_STATE="+filepath.Join(e.dir, "deployments.json"),
		"FAKE_SCHEMA="+filepath.Join(e.dir, "schema"),
		"FAKE_LOG="+filepath.Join(e.dir, "log"),
	)
	cmd.Env = append(cmd.Env, env...)

	return cmd
}

func (e *environment) run(args []string, env ...string) (string, error) {
	e.t.Helper()
	out, err := e.command(args, env...).CombinedOutput()

	return string(out), err
}

func (e *environment) deploy(target string, env ...string) (string, error) {
	return e.run([]string{"deploy"}, append(env, "TARGET="+target)...)
}

func (e *environment) rollback(revert string, env ...string) (string, error) {
	return e.run([]string{"rollback"}, append([]string{"CONFIRM=rollback", "REVERT_DATABASE=" + revert}, env...)...)
}

// log returns the database operations since the last call.
func (e *environment) log() []string {
	e.t.Helper()
	content, err := os.ReadFile(filepath.Join(e.dir, "log"))
	if os.IsNotExist(err) {
		return nil
	}
	require.NoError(e.t, err)
	require.NoError(e.t, os.Remove(filepath.Join(e.dir, "log")))

	return strings.Split(strings.TrimSpace(string(content)), "\n")
}

// releases returns "type state" of each release, oldest first.
func (e *environment) releases() []string {
	e.t.Helper()
	content, err := os.ReadFile(filepath.Join(e.dir, "deployments.json"))
	require.NoError(e.t, err)
	var deployments []struct {
		Payload  record `json:"payload"`
		Statuses []struct {
			State string `json:"state"`
		} `json:"statuses"`
	}
	require.NoError(e.t, json.Unmarshal(content, &deployments))

	var releases []string
	for _, deployment := range slices.Backward(deployments) {
		releases = append(releases, deployment.Payload.Type+" "+deployment.Statuses[0].State)
	}

	return releases
}

// seed commits the data a reset database is filled with.
func (e *environment) seed(content string) string {
	e.t.Helper()
	require.NoError(e.t, os.WriteFile(filepath.Join(e.repo, "postgres", "seed.sql"), []byte(content), 0o600))
	e.git("add", ".")

	return e.commit("")
}

func TestRun_Deploy(t *testing.T) {
	t.Run("success - migrates, then publishes", func(t *testing.T) {
		e := newEnvironment(t)
		first := e.commit("000001")

		out, err := e.deploy(first)

		require.NoError(t, err, out)
		assert.Equal(t, []string{"up"}, e.log())
		running, _, _ := e.fake.state()
		assert.Equal(t, first, running)
		assert.Equal(t, []string{"deploy success"}, e.releases())
	})

	t.Run("success - without a new migration the database is left alone", func(t *testing.T) {
		e := newEnvironment(t)
		out, err := e.deploy(e.commit("000001"))
		require.NoError(t, err, out)
		e.log()

		out, err = e.deploy(e.commit(""))

		require.NoError(t, err, out)
		assert.Empty(t, e.log())
		assert.Equal(t, []string{"deploy success", "deploy success"}, e.releases())
	})

	t.Run("error - failed migration is recorded and nothing is published", func(t *testing.T) {
		e := newEnvironment(t)

		out, err := e.deploy(e.commit("000001"), "FAKE_UP_FAILS=1")

		assert.Error(t, err, out)
		_, _, calls := e.fake.state()
		assert.Empty(t, calls)
		assert.Equal(t, []string{"deploy failure"}, e.releases())
	})
}

func TestRun_Cancel(t *testing.T) {
	// A cancelled workflow signals only the process it started.
	for name, signal := range map[string]os.Signal{"SIGINT": os.Interrupt, "SIGTERM": syscall.SIGTERM} {
		t.Run("error - "+name+" while waiting restores the image", func(t *testing.T) {
			e := newEnvironment(t)
			first := e.commit("000001")
			out, err := e.deploy(first)
			require.NoError(t, err, out)
			second := e.commit("")
			e.fake.setBroken(second)

			var output strings.Builder
			cmd := e.command([]string{"deploy"}, "TARGET="+second, "WAIT_SECONDS=60")
			cmd.Stdout, cmd.Stderr = &output, &output
			cmd.WaitDelay = time.Second
			require.NoError(t, cmd.Start())
			require.Eventually(t, func() bool {
				_, _, calls := e.fake.state()
				return slices.Contains(calls, "deploy "+second)
			}, 10*time.Second, 50*time.Millisecond)
			start := time.Now()
			require.NoError(t, cmd.Process.Signal(signal))

			err = cmd.Wait()

			assert.Error(t, err)
			assert.Less(t, time.Since(start), 5*time.Second, output.String())
			_, image, _ := e.fake.state()
			assert.Equal(t, "ghcr.io/me/app:"+first, image, output.String())
			assert.Equal(t, []string{"deploy success", "deploy failure"}, e.releases())
		})
	}
}

func TestRun_Rollback(t *testing.T) {
	setup := func(t *testing.T) (*environment, string, string) {
		t.Helper()
		e := newEnvironment(t)
		first := e.commit("000001")
		out, err := e.deploy(first)
		require.NoError(t, err, out)
		second := e.commit("000002")
		out, err = e.deploy(second)
		require.NoError(t, err, out)
		e.log()

		return e, first, second
	}

	t.Run("success - image only", func(t *testing.T) {
		e, first, _ := setup(t)

		out, err := e.rollback("false")

		require.NoError(t, err, out)
		running, _, _ := e.fake.state()
		assert.Equal(t, first, running)
		assert.Empty(t, e.log())
		assert.Equal(t, []string{"deploy success", "deploy success", "rollback success"}, e.releases())
	})

	t.Run("success - reverts the database after publishing", func(t *testing.T) {
		e, first, _ := setup(t)

		out, err := e.rollback("true")

		require.NoError(t, err, out)
		running, _, _ := e.fake.state()
		assert.Equal(t, first, running)
		assert.Equal(t, []string{"goto 1"}, e.log())
	})

	t.Run("success - a failed rollback can be repeated", func(t *testing.T) {
		e, first, second := setup(t)
		e.fake.setBroken(first)
		out, err := e.rollback("true")
		require.Error(t, err, out)
		_, image, _ := e.fake.state()
		assert.Equal(t, "ghcr.io/me/app:"+second, image)
		assert.Empty(t, e.log())
		e.fake.setBroken("")

		out, err = e.rollback("true")

		require.NoError(t, err, out)
		assert.Equal(t, []string{"goto 1"}, e.log())
	})

	t.Run("error - without the confirmation", func(t *testing.T) {
		e, _, second := setup(t)

		out, err := e.rollback("false", "CONFIRM=yes")

		assert.Error(t, err, out)
		running, _, _ := e.fake.state()
		assert.Equal(t, second, running)
	})

	t.Run("error - second rollback in a row creates no record", func(t *testing.T) {
		e, _, _ := setup(t)
		out, err := e.rollback("false")
		require.NoError(t, err, out)

		out, err = e.rollback("false")

		assert.Error(t, err, out)
		assert.Len(t, e.releases(), 3)
	})
}

func TestRun_Environment(t *testing.T) {
	t.Run("error - each environment has its own release history", func(t *testing.T) {
		e := newEnvironment(t)
		out, err := e.deploy(e.commit("000001"))
		require.NoError(t, err, out)
		out, err = e.deploy(e.commit(""))
		require.NoError(t, err, out)

		out, err = e.rollback("false", "ENVIRONMENT=staging")

		assert.Error(t, err, out)
		assert.Contains(t, out, "no release to roll back")
	})
}

func TestRun_Reset(t *testing.T) {
	dev := []string{"ENVIRONMENT=dev", "RESET_DB=true"}

	t.Run("success - empties the database, migrates and seeds it", func(t *testing.T) {
		e := newEnvironment(t)
		e.commit("000001")

		out, err := e.deploy(e.seed("SELECT 'seed';"), dev...)

		require.NoError(t, err, out)
		assert.Equal(t, []string{"reset", "up", "SELECT 'seed';"}, e.log())
	})

	t.Run("success - without a seed file", func(t *testing.T) {
		e := newEnvironment(t)

		out, err := e.deploy(e.commit("000001"), dev...)

		require.NoError(t, err, out)
		assert.Equal(t, []string{"reset", "up"}, e.log())
	})

	t.Run("success - a dirty database ahead of the files is no obstacle", func(t *testing.T) {
		e := newEnvironment(t)
		require.NoError(t, os.WriteFile(filepath.Join(e.dir, "schema"), []byte("5 (dirty)"), 0o600))

		out, err := e.deploy(e.commit("000001"), dev...)

		require.NoError(t, err, out)
		assert.Equal(t, []string{"reset", "up"}, e.log())
	})

	t.Run("success - restarts a commit that is already running", func(t *testing.T) {
		e := newEnvironment(t)
		commit := e.commit("000001")
		out, err := e.deploy(commit, dev...)
		require.NoError(t, err, out)
		e.log()

		out, err = e.deploy(commit, dev...)

		require.NoError(t, err, out)
		assert.Equal(t, []string{"reset", "up"}, e.log())
		_, _, calls := e.fake.state()
		assert.Equal(t, 2, strings.Count(strings.Join(calls, "\n"), "deploy "+commit))
	})

	for name, env := range map[string][]string{
		"without an environment": {"RESET_DB=true"},
		"on production":          {"RESET_DB=true", "ENVIRONMENT=Production"},
		"on prod":                {"RESET_DB=true", "ENVIRONMENT=prod"},
	} {
		t.Run("error - refused "+name, func(t *testing.T) {
			e := newEnvironment(t)

			out, err := e.deploy(e.commit("000001"), env...)

			assert.Error(t, err, out)
			assert.Empty(t, e.log())
			_, _, calls := e.fake.state()
			assert.Empty(t, calls)
		})
	}
}
