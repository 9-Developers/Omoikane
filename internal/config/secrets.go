package config

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
)

// Environment variables that hold secrets. Each can instead be set with
// fileSuffix appended, naming a file to read the value from.
const (
	envForgejoToken         = "OMOIKANE_FORGEJO_TOKEN"
	envForgejoWebhookSecret = "OMOIKANE_FORGEJO_WEBHOOK_SECRET"
	envGitHubAppID          = "OMOIKANE_GITHUB_APP_ID"
	envGitHubPrivateKey     = "OMOIKANE_GITHUB_PRIVATE_KEY"
	envGitHubWebhookSecret  = "OMOIKANE_GITHUB_WEBHOOK_SECRET"

	fileSuffix = "_FILE"
)

const redacted = "[redacted]"

// Secrets are the credentials for Forgejo and GitHub.
type Secrets struct {
	ForgejoToken         Secret
	ForgejoWebhookSecret Secret
	GitHubAppID          int64
	// GitHubPrivateKey is the App's PEM-encoded RSA private key.
	GitHubPrivateKey    Secret
	GitHubWebhookSecret Secret
}

// Secret is a sensitive string that is redacted when formatted, logged, or
// marshaled. Call Reveal to get the value.
type Secret struct {
	// value is a pointer because fmt skips the Format method for values in
	// unexported fields. In that case it prints an address, not the secret.
	value *string
}

// NewSecret wraps value.
func NewSecret(value string) Secret {
	return Secret{value: &value}
}

// Reveal returns the secret value. Never log the result.
func (s Secret) Reveal() string {
	if s.value == nil {
		return ""
	}
	return *s.value
}

// String returns a placeholder.
func (s Secret) String() string { return redacted }

// Format implements fmt.Formatter so that every verb prints a placeholder.
func (s Secret) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

// LogValue implements slog.LogValuer.
func (s Secret) LogValue() slog.Value { return slog.StringValue(redacted) }

// MarshalText implements encoding.TextMarshaler, which encoding/json uses.
func (s Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// loadSecrets reads every secret from the environment. Errors name the
// variable but never include its value.
func loadSecrets() (Secrets, error) {
	var errs []error
	read := func(name string) string {
		value, err := readSecret(name)
		if err != nil {
			errs = append(errs, err)
		}
		return value
	}

	s := Secrets{
		ForgejoToken:         NewSecret(read(envForgejoToken)),
		ForgejoWebhookSecret: NewSecret(read(envForgejoWebhookSecret)),
		GitHubWebhookSecret:  NewSecret(read(envGitHubWebhookSecret)),
	}
	if raw := read(envGitHubAppID); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			errs = append(errs, fmt.Errorf("%s is not a positive integer", envGitHubAppID))
		}
		s.GitHubAppID = id
	}
	if raw := read(envGitHubPrivateKey); raw != "" {
		if !isRSAPrivateKey(raw) {
			errs = append(errs, fmt.Errorf("%s is not a PEM-encoded RSA private key", envGitHubPrivateKey))
		}
		s.GitHubPrivateKey = NewSecret(raw)
	}
	if err := errors.Join(errs...); err != nil {
		return Secrets{}, err
	}
	return s, nil
}

// readSecret returns the value of the variable name, or the contents of the
// file named by name_FILE. Surrounding whitespace is removed, because secret
// files usually end in a newline.
func readSecret(name string) (string, error) {
	value, path := os.Getenv(name), os.Getenv(name+fileSuffix)
	source := name
	switch {
	case value != "" && path != "":
		return "", fmt.Errorf("%s and %s are both set", name, name+fileSuffix)
	case value == "" && path == "":
		return "", fmt.Errorf("%s or %s is required", name, name+fileSuffix)
	case path != "":
		source = name + fileSuffix
		data, err := os.ReadFile(path)
		if err != nil {
			// Leave out the path in case the secret itself was put in the
			// _FILE variable.
			var pathErr *os.PathError
			if errors.As(err, &pathErr) {
				err = pathErr.Err
			}
			return "", fmt.Errorf("read %s: %w", source, err)
		}
		value = string(data)
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return "", fmt.Errorf("%s is empty", source)
	}
	return value, nil
}

// isRSAPrivateKey accepts PKCS #1, which GitHub issues, and PKCS #8.
func isRSAPrivateKey(s string) bool {
	block, _ := pem.Decode([]byte(s))
	if block == nil {
		return false
	}
	if _, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return true
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return false
	}
	_, ok := key.(*rsa.PrivateKey)
	return ok
}
