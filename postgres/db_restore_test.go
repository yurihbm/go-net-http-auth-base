package postgres

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
)

const (
	rcloneImage    = "rclone/rclone:1.76.1"
	backupPassword = "backup-password-1234"
)

// make db-restore runs on the operator's machine, so it is run from here against
// the test server, with its own containers.
func TestDBRestore(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	ctx := context.Background()
	container, err := runTestPostgresContainer(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, testcontainers.TerminateContainer(container)) })
	require.NoError(t, container.CopyFileToContainer(ctx, filepath.Join("..", "docker", "postgres", "provision.sh"), provisionScriptPath, 0o755))

	adminURL, err := container.ConnectionString(ctx, "sslmode=disable")
	require.NoError(t, err)
	urlFor := func(role, password, db string) string {
		u, err := url.Parse(adminURL)
		require.NoError(t, err)
		u.User = url.UserPassword(role, password)
		u.Path = "/" + db
		return u.String()
	}
	query := func(db, sql string) (string, error) {
		conn, err := pgx.Connect(ctx, urlFor(testDBUser, testDBPassword, db))
		if err != nil {
			return "", err
		}
		defer func() { assert.NoError(t, conn.Close(ctx)) }()
		var value string
		err = conn.QueryRow(ctx, sql).Scan(&value)
		return value, err
	}
	execSQL := func(db, sql string) {
		conn, err := pgx.Connect(ctx, urlFor(testDBUser, testDBPassword, db))
		require.NoError(t, err)
		defer func() { assert.NoError(t, conn.Close(ctx)) }()
		_, err = conn.Exec(ctx, sql)
		require.NoError(t, err)
	}

	// An encrypted backup of a database, in the format of Dokploy's and the CI's.
	backup := func(db, name string) string {
		execInContainer(t, container, nil, "sh", "-c",
			"pg_dump -U "+testDBUser+" -Fc --no-acl --no-owner "+db+" | gzip > /tmp/"+name)
		reader, err := container.CopyFileFromContainer(ctx, "/tmp/"+name)
		require.NoError(t, err)
		defer func() { assert.NoError(t, reader.Close()) }()
		content, err := io.ReadAll(reader)
		require.NoError(t, err)
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), content, 0o600))

		//nolint:gosec // test-controlled arguments
		// as this user: on Linux the files would belong to root and stay in the temporary folder
		cmd := exec.Command("docker", "run", "--rm", "--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
			"-e", "RCLONE_CONFIG=/dev/null", "-e", "BACKUP_PASSWORD", "-v", dir+":/work", "--entrypoint", "sh", rcloneImage, "-c",
			`RCLONE_CRYPT_PASSWORD="$(rclone obscure "$BACKUP_PASSWORD")" RCLONE_CRYPT_REMOTE=/work/encrypted `+
				`RCLONE_CRYPT_FILENAME_ENCRYPTION=off rclone copyto /work/`+name+` :crypt:`+name)
		cmd.Env = append(os.Environ(), "BACKUP_PASSWORD="+backupPassword)
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, string(output))
		return filepath.Join(dir, "encrypted", name+".bin")
	}

	ip, err := container.ContainerIP(ctx)
	require.NoError(t, err)
	restore := func(db, file, password string) (string, error) {
		superuser := url.URL{Scheme: "postgresql", User: url.UserPassword(testDBUser, testDBPassword), Host: ip + ":5432", Path: "/postgres", RawQuery: "sslmode=disable"}
		env := filepath.Join(t.TempDir(), "restore.env")
		require.NoError(t, os.WriteFile(env, []byte(strings.Join([]string{
			"DB_SUPERUSER_URL=" + superuser.String(),
			"DB_NAME=" + db,
			"DB_OWNER_USER=" + db + "_owner",
			"DB_OWNER_PASSWORD=owner-pw",
			"DB_APP_USER=" + db + "_api",
			"DB_APP_PASSWORD=api-pw",
			"BACKUP_PASSWORD=" + password,
		}, "\n")), 0o600))
		//nolint:gosec // test-controlled arguments
		output, err := exec.Command("make", "-C", "..", "db-restore", "env="+env, "file="+file).CombinedOutput()
		return string(output), err
	}

	code, output := provision(t, container, "source", "source_owner", "source_api")
	require.Zero(t, code, output)
	require.NoError(t, runTestMigrations(urlFor("source_owner", provisionPassword("source_owner"), "source")))
	execSQL("source", "SET ROLE source_owner; CREATE TABLE marker (v text); INSERT INTO marker VALUES ('from the backup')")
	sourceBackup := backup("source", "source_2030-01-01.sql.gz")

	t.Run("success - restores into a new database the api role can use", func(t *testing.T) {
		output, err := restore("restored", sourceBackup, backupPassword)
		require.NoError(t, err, output)
		assert.NotContains(t, output, "NOTICE: Config file")

		conn, err := pgx.Connect(ctx, urlFor("restored_api", "api-pw", "restored"))
		require.NoError(t, err)
		defer func() { assert.NoError(t, conn.Close(ctx)) }()
		var value string
		require.NoError(t, conn.QueryRow(ctx, "SELECT v FROM marker").Scan(&value))
		assert.Equal(t, "from the backup", value)

		owner, err := query("restored", "SELECT pg_get_userbyid(relowner) FROM pg_class WHERE relname = 'users'")
		require.NoError(t, err)
		assert.Equal(t, "restored_owner", owner)
	})

	t.Run("success - running it again changes nothing", func(t *testing.T) {
		execSQL("restored", "UPDATE marker SET v = 'written after the restore'")

		output, err := restore("restored", sourceBackup, backupPassword)

		require.NoError(t, err, output)
		assert.Contains(t, output, "already restored")
		value, err := query("restored", "SELECT v FROM marker")
		require.NoError(t, err)
		assert.Equal(t, "written after the restore", value)
	})

	t.Run("error - refuses a database that holds other data", func(t *testing.T) {
		execSQL("source", "UPDATE marker SET v = 'newer'")

		output, err := restore("restored", backup("source", "source_2030-01-02.sql.gz"), backupPassword)

		require.Error(t, err)
		assert.Contains(t, output, "is not empty")
		value, err := query("restored", "SELECT v FROM marker")
		require.NoError(t, err)
		assert.Equal(t, "written after the restore", value)
	})

	t.Run("error - a wrong password creates nothing", func(t *testing.T) {
		output, err := restore("never", sourceBackup, "wrong-password-1234")

		require.Error(t, err, output)
		_, err = query("postgres", "SELECT datname FROM pg_database WHERE datname = 'never'")
		assert.ErrorIs(t, err, pgx.ErrNoRows)
	})

	// An event trigger needs a superuser and comes last in a dump, after the table.
	t.Run("error - a restore that fails midway leaves the database empty", func(t *testing.T) {
		execSQL("postgres", "CREATE DATABASE broken_source")
		execSQL("broken_source", `CREATE TABLE first (v text);
			CREATE FUNCTION noop() RETURNS event_trigger LANGUAGE plpgsql AS 'BEGIN END';
			CREATE EVENT TRIGGER noop ON ddl_command_end EXECUTE FUNCTION noop()`)

		output, err := restore("broken", backup("broken_source", "broken.sql.gz"), backupPassword)

		require.Error(t, err)
		assert.Contains(t, output, "permission denied")
		tables, err := query("broken", "SELECT count(*)::text FROM pg_tables WHERE schemaname = 'public'")
		require.NoError(t, err)
		assert.Equal(t, "0", tables)
	})
}
