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

// fakeDocker runs `migrate` and `pg_dump` against a schema version kept in a file.
const fakeDocker = `#!/bin/sh
case "$*" in
pull*) ;;
*pg_dump*) echo "backup" >>"$FAKE_LOG"; echo dump ;;
*pg_restore*) cat >/dev/null ;;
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

// fakeRclone maps the remote "backup:" to a folder.
const fakeRclone = `#!/bin/sh
path() { printf '%s/%s' "$FAKE_REMOTE" "${1#backup:}"; }
case $1 in
copyto) mkdir -p "$(dirname "$(path "$3")")"; cp "$2" "$(path "$3")" ;;
lsf) ls "$(path "$2")" ;;
deletefile) rm "$(path "$2")" ;;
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
	require.NoError(t, os.WriteFile(filepath.Join(e.dir, "bin", "rclone"), []byte(fakeRclone), 0o700)) //nolint:gosec // the fake has to be executable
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
		"APP_NAME=app",
		"MIGRATE_DATABASE_URL=postgres://owner@db/app",
		"FAKE_GH_STATE="+filepath.Join(e.dir, "deployments.json"),
		"FAKE_SCHEMA="+filepath.Join(e.dir, "schema"),
		"FAKE_LOG="+filepath.Join(e.dir, "log"),
		"FAKE_REMOTE="+filepath.Join(e.dir, "remote"),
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

func (e *environment) backups() []string {
	e.t.Helper()
	matches, err := filepath.Glob(filepath.Join(e.dir, "remote", "app", "pre-migration", "*"))
	require.NoError(e.t, err)

	return matches
}

func TestRun_Deploy(t *testing.T) {
	t.Run("success - backs up before migrating, then publishes", func(t *testing.T) {
		e := newEnvironment(t)
		first := e.commit("000001")

		out, err := e.deploy(first)

		require.NoError(t, err, out)
		assert.Equal(t, []string{"backup", "up"}, e.log())
		running, _, _ := e.fake.state()
		assert.Equal(t, first, running)
		assert.Len(t, e.backups(), 1)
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

	t.Run("success - keeps the 7 newest backups", func(t *testing.T) {
		e := newEnvironment(t)
		folder := filepath.Join(e.dir, "remote", "app", "pre-migration")
		require.NoError(t, os.MkdirAll(folder, 0o750))
		for _, day := range []string{"01", "02", "03", "04", "05", "06", "07", "08"} {
			require.NoError(t, os.WriteFile(filepath.Join(folder, "200001"+day+"T000000Z-old.dump.gz"), nil, 0o600))
		}

		out, err := e.deploy(e.commit("000001"))

		require.NoError(t, err, out)
		assert.Len(t, e.backups(), 7)
		assert.NoFileExists(t, filepath.Join(folder, "20000102T000000Z-old.dump.gz"))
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
		assert.Equal(t, []string{"backup", "goto 1"}, e.log())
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
		assert.Equal(t, []string{"backup", "goto 1"}, e.log())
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
