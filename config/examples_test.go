package config

import (
	"testing"

	"github.com/joho/godotenv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestLoadExamples keeps the example env files of the API in step with Load.
func TestLoadExamples(t *testing.T) {
	for file, env := range map[string]string{
		"../.env.local.example":      "development",
		"../.env.production.example": "production",
	} {
		t.Run("success - "+file, func(t *testing.T) {
			values, err := godotenv.Read(file)
			require.NoError(t, err)
			// each deployment generates its own
			values["JWT_SECRET"] = "a-secret-with-at-least-32-characters!"
			for name, value := range values {
				t.Setenv(name, value)
			}

			cfg, err := Load()

			require.NoError(t, err)
			assert.Equal(t, env, cfg.Env)
		})
	}
}
