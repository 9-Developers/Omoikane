package config

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

var testKey = sync.OnceValue(func() *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return key
})

func pkcs1PEM() string {
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(testKey()),
	}))
}

func pkcs8PEM(t *testing.T, key any) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// setSecrets sets every secret to a valid value and clears the _FILE
// variables, so the caller's environment cannot affect the test.
func setSecrets(t *testing.T) {
	t.Helper()
	for name, value := range map[string]string{
		envForgejoToken:         "forgejo-token",
		envForgejoWebhookSecret: "forgejo-webhook",
		envGitHubAppID:          "12345",
		envGitHubPrivateKey:     pkcs1PEM(),
		envGitHubWebhookSecret:  "github-webhook",
	} {
		t.Setenv(name, value)
		t.Setenv(name+fileSuffix, "")
	}
}

func TestLoadSecretsFromEnvironment(t *testing.T) {
	setSecrets(t)
	s, err := loadSecrets()
	if err != nil {
		t.Fatal(err)
	}
	if s.GitHubAppID != 12345 {
		t.Errorf("GitHubAppID = %d", s.GitHubAppID)
	}
	for name, got := range map[string][2]string{
		"ForgejoToken":         {s.ForgejoToken.Reveal(), "forgejo-token"},
		"ForgejoWebhookSecret": {s.ForgejoWebhookSecret.Reveal(), "forgejo-webhook"},
		"GitHubPrivateKey":     {s.GitHubPrivateKey.Reveal(), strings.TrimSpace(pkcs1PEM())},
		"GitHubWebhookSecret":  {s.GitHubWebhookSecret.Reveal(), "github-webhook"},
	} {
		if got[0] != got[1] {
			t.Errorf("%s has the wrong value", name)
		}
	}
}

func TestLoadSecretsFromFiles(t *testing.T) {
	setSecrets(t)
	for name, value := range map[string]string{
		envForgejoToken:     "from-file\n",
		envGitHubAppID:      "678\n",
		envGitHubPrivateKey: pkcs8PEM(t, testKey()),
	} {
		t.Setenv(name, "")
		t.Setenv(name+fileSuffix, writeFile(t, value))
	}
	s, err := loadSecrets()
	if err != nil {
		t.Fatal(err)
	}
	if got := s.ForgejoToken.Reveal(); got != "from-file" {
		t.Errorf("ForgejoToken = %q", got)
	}
	if s.GitHubAppID != 678 {
		t.Errorf("GitHubAppID = %d", s.GitHubAppID)
	}
}

func TestLoadSecretsReportsAllMissing(t *testing.T) {
	setSecrets(t)
	names := []string{
		envForgejoToken, envForgejoWebhookSecret, envGitHubAppID,
		envGitHubPrivateKey, envGitHubWebhookSecret,
	}
	for _, name := range names {
		t.Setenv(name, "")
	}
	_, err := loadSecrets()
	if err == nil {
		t.Fatal("loadSecrets succeeded")
	}
	for _, name := range names {
		if !strings.Contains(err.Error(), name+" or ") {
			t.Errorf("error does not mention %s: %v", name, err)
		}
	}
}

func TestLoadSecretsErrors(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const leak = "hunter2"
	tests := []struct {
		name        string
		env         string
		value, file string
		want        string
		wantErr     error
	}{
		{"both set", envForgejoToken, leak, writeFile(t, leak), "both set", nil},
		{"blank value", envGitHubWebhookSecret, " \n", "", "is empty", nil},
		{"blank file", envForgejoWebhookSecret, "", writeFile(t, "\n"), "_FILE is empty", nil},
		{"missing file", envForgejoToken, "", filepath.Join(t.TempDir(), leak), "read ", os.ErrNotExist},
		{"app ID not a number", envGitHubAppID, leak, "", "positive integer", nil},
		{"app ID zero", envGitHubAppID, "0", "", "positive integer", nil},
		{"key not PEM", envGitHubPrivateKey, leak, "", "RSA private key", nil},
		{"key not RSA", envGitHubPrivateKey, pkcs8PEM(t, ecKey), "", "RSA private key", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setSecrets(t)
			t.Setenv(tt.env, tt.value)
			t.Setenv(tt.env+fileSuffix, tt.file)
			_, err := loadSecrets()
			if err == nil {
				t.Fatal("loadSecrets succeeded")
			}
			if msg := err.Error(); !strings.Contains(msg, tt.want) || !strings.Contains(msg, tt.env) {
				t.Errorf("error = %q, want it to contain %q and %s", msg, tt.want, tt.env)
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Errorf("error = %v, want it to wrap %v", err, tt.wantErr)
			}
			if strings.Contains(err.Error(), leak) {
				t.Errorf("error leaks the secret: %v", err)
			}
		})
	}
}

func TestSecretIsRedacted(t *testing.T) {
	const leak = "hunter2"
	cfg := Config{Secrets: Secrets{ForgejoToken: NewSecret(leak)}}
	hidden := struct{ s Secret }{NewSecret(leak)}

	var out bytes.Buffer
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		fmt.Fprintf(&out, verb+"\n", cfg.Secrets.ForgejoToken)
		fmt.Fprintf(&out, verb+"\n", cfg)
		fmt.Fprintf(&out, verb+"\n", &cfg)
		fmt.Fprintf(&out, verb+"\n", hidden)
	}
	for _, h := range []slog.Handler{slog.NewTextHandler(&out, nil), slog.NewJSONHandler(&out, nil)} {
		slog.New(h).Info("test", "secret", cfg.Secrets.ForgejoToken, "config", cfg)
	}
	if err := json.NewEncoder(&out).Encode(cfg); err != nil {
		t.Fatal(err)
	}

	got := out.String()
	if strings.Contains(got, leak) || strings.Contains(got, fmt.Sprintf("%x", leak)) {
		t.Errorf("output leaks the secret:\n%s", got)
	}
	if !strings.Contains(got, redacted) {
		t.Error("output has no redaction placeholder")
	}
	if (Secret{}).Reveal() != "" {
		t.Error("zero Secret is not empty")
	}
}
