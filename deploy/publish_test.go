package deploy_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
)

// fakeServer is both the application and Dokploy.
type fakeServer struct {
	mu sync.Mutex

	running string // commit the application answers with, empty when it is down
	image   string // image field of the Dokploy application

	status       int    // status of /ready when up
	broken       string // commit that never starts
	refuseDeploy bool

	calls []string
}

func (f *fakeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)

	switch r.URL.Path {
	case "/ready":
		if f.running == "" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Header().Set("X-Commit", f.running)
		want := r.URL.Query().Get("commit")
		switch {
		case f.status != 0:
			w.WriteHeader(f.status)
		case want != "" && want != f.running:
			w.WriteHeader(http.StatusPreconditionFailed)
		}
	case "/api/application.saveDockerProvider":
		if r.Header.Get("x-api-key") != "key" || body["applicationId"] != "app" ||
			body["username"] != nil || body["password"] != nil || body["registryUrl"] != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.image, _ = body["dockerImage"].(string)
		f.calls = append(f.calls, "image "+f.image)
	case "/api/application.deploy":
		title, _ := body["title"].(string)
		f.calls = append(f.calls, "deploy "+title)
		if f.refuseDeploy {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if title != f.broken {
			f.running, f.status = title, 0
		}
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// state reads the fake under its lock: the requests come from a subprocess, so
// nothing else orders them with the test.
func (f *fakeServer) state() (running, image string, calls []string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.running, f.image, slices.Clone(f.calls)
}

func (f *fakeServer) setBroken(commit string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.broken = commit
}

func publish(t *testing.T, fake *fakeServer, args ...string) (string, error) {
	t.Helper()
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)

	//nolint:gosec // arguments come from the test
	cmd := exec.Command("sh", append([]string{"publish.sh"}, args...)...)
	cmd.Env = append(publishEnv(server.URL), "PATH="+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()

	return string(out), err
}

func publishEnv(url string) []string {
	return []string{
		"API_URL=" + url,
		"DOKPLOY_URL=" + url,
		"DOKPLOY_API_KEY=key",
		"DOKPLOY_APPLICATION_ID=app",
		"IMAGE_REPOSITORY=ghcr.io/me/app",
		"WAIT_SECONDS=3",
		"RETRY_DELAY=1",
		"SETTLE_SECONDS=0",
	}
}

func TestPublish(t *testing.T) {
	t.Run("success - publishes and confirms the commit", func(t *testing.T) {
		fake := &fakeServer{running: "aaa"}

		out, err := publish(t, fake, "bbb", "aaa")

		assert.NoError(t, err, out)
		_, _, calls := fake.state()
		assert.Equal(t, []string{"image ghcr.io/me/app:bbb", "deploy bbb"}, calls)
	})

	t.Run("success - target already running", func(t *testing.T) {
		fake := &fakeServer{running: "bbb"}

		out, err := publish(t, fake, "bbb", "aaa")

		assert.NoError(t, err, out)
		_, _, calls := fake.state()
		assert.Empty(t, calls)
	})

	t.Run("success - publishes a fix while the application answers 503", func(t *testing.T) {
		fake := &fakeServer{running: "aaa", status: http.StatusServiceUnavailable}

		out, err := publish(t, fake, "bbb", "aaa")

		assert.NoError(t, err, out)
		running, _, _ := fake.state()
		assert.Equal(t, "bbb", running)
	})

	t.Run("error - commit never starts restores the image", func(t *testing.T) {
		fake := &fakeServer{running: "aaa", broken: "bbb"}

		out, err := publish(t, fake, "bbb", "aaa")

		assert.Error(t, err, out)
		assert.Contains(t, out, "bbb did not answer on /ready within 3s")
		assert.NotContains(t, out, "curl:")
		_, _, calls := fake.state()
		assert.Equal(t, []string{"image ghcr.io/me/app:bbb", "deploy bbb", "image ghcr.io/me/app:aaa"}, calls)
	})

	t.Run("error - deploy refused restores the image", func(t *testing.T) {
		fake := &fakeServer{running: "aaa", refuseDeploy: true}

		out, err := publish(t, fake, "bbb", "aaa")

		assert.Error(t, err, out)
		_, image, _ := fake.state()
		assert.Equal(t, "ghcr.io/me/app:aaa", image)
	})

	t.Run("error - first deploy has no image to restore", func(t *testing.T) {
		fake := &fakeServer{broken: "bbb"}

		out, err := publish(t, fake, "bbb", "")

		assert.Error(t, err, out)
		_, _, calls := fake.state()
		assert.Equal(t, []string{"image ghcr.io/me/app:bbb", "deploy bbb"}, calls)
	})
}
