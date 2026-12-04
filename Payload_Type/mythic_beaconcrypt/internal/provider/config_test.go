package provider

import (
	wire "github.com/MythicMeta/MythicContainer/cryptoproviderstructs"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

func configEnvironment(t *testing.T) {
	t.Helper()
	for _, name := range []string{"BEACONCRYPT_PROVIDER_NAME", "RABBITMQ_URL", "RABBITMQ_HOST", "RABBITMQ_PORT", "RABBITMQ_USER", "RABBITMQ_PASSWORD", "RABBITMQ_VHOST", "BEACONCRYPT_RPC_TIMEOUT", "BEACONCRYPT_SERVER_KID", "BEACONCRYPT_NAMESPACE", "BEACONCRYPT_STATE_ID", "BEACONCRYPT_MAX_PROFILES", "BEACONCRYPT_MAX_SESSIONS", "BEACONCRYPT_RESULT_RETENTION_SECONDS"} {
		t.Setenv(name, "")
	}
	t.Setenv("RABBITMQ_URL", "amqp://"+environmentUser+":"+url.QueryEscape(environmentPassword)+"@127.0.0.1:5672/mythic_vhost")
}

// The credentials of configEnvironment's broker URL.
const environmentUser, environmentPassword = "env-user-5c2d", "env-secret/91e4"

// requireNoCredentials fails if err names any of the credentials, as written
// or URL-escaped.
func requireNoCredentials(t *testing.T, err error, credentials ...string) {
	t.Helper()
	for _, credential := range credentials {
		for _, form := range []string{credential, url.QueryEscape(credential), url.PathEscape(credential)} {
			if strings.Contains(err.Error(), form) {
				t.Fatalf("configuration error discloses %q: %v", credential, err)
			}
		}
	}
}

func TestLoadConfigDefaults(t *testing.T) {
	configEnvironment(t)
	config, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if config.Service.Name != "beaconcrypt" || config.Service.RPCTimeout != 20*time.Second || config.Engine.Namespace != "beaconcrypt" || config.Engine.ResultRetentionSeconds != 86400 || config.Service.Capabilities.MaxMessageBytes != 32<<20 {
		t.Fatalf("unexpected defaults: %#v", config)
	}
}

// Mythic rejects a registration that advertises less than 300 seconds of
// result retention, so that is the smallest value the provider starts with.
func TestLoadConfigAcceptsMythicsMinimumRetention(t *testing.T) {
	configEnvironment(t)
	t.Setenv("BEACONCRYPT_RESULT_RETENTION_SECONDS", "300")
	config, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if config.Service.Capabilities.ResultRetentionSeconds != 300 {
		t.Fatalf("advertised retention %d, want 300", config.Service.Capabilities.ResultRetentionSeconds)
	}
}

// Mythic's retention job reads the advertised retention as a 32-bit integer;
// a larger value makes it fail and prune nothing for any provider.
func TestLoadConfigRefusesRetentionAboveMythicsIntegerRange(t *testing.T) {
	for _, value := range []string{"2147483648", "4294967296", "9223372036854775807", "9223372036854775808"} {
		t.Run(value, func(t *testing.T) {
			configEnvironment(t)
			t.Setenv("BEACONCRYPT_RESULT_RETENTION_SECONDS", value)
			if _, err := LoadConfig(); err == nil || !strings.Contains(err.Error(), "2147483647") {
				t.Fatalf("retention %s: %v, want a refusal naming the limit", value, err)
			}
		})
	}
	configEnvironment(t)
	t.Setenv("BEACONCRYPT_RESULT_RETENTION_SECONDS", "2147483647")
	config, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if got := config.Service.Capabilities.ResultRetentionSeconds; got != 2147483647 {
		t.Fatalf("advertised retention %d, want 2147483647", got)
	}
}

func TestLoadConfigEscapesBrokerCredentialsAndVirtualHost(t *testing.T) {
	configEnvironment(t)
	t.Setenv("RABBITMQ_URL", "")
	t.Setenv("RABBITMQ_HOST", "::1")
	t.Setenv("RABBITMQ_PORT", "5673")
	t.Setenv("RABBITMQ_USER", "provider@mythic")
	t.Setenv("RABBITMQ_PASSWORD", "p@ss:/?#%word")
	t.Setenv("RABBITMQ_VHOST", "test space")
	config, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(config.Service.AMQPURL)
	if err != nil {
		t.Fatal(err)
	}
	password, _ := parsed.User.Password()
	if parsed.Hostname() != "::1" || parsed.Port() != "5673" || parsed.User.Username() != "provider@mythic" || password != "p@ss:/?#%word" || parsed.Path != "/test space" {
		t.Fatal("broker URL changed credentials, host, or virtual host")
	}
}

// Each case asserts on the broker credentials its own environment carries.
func TestLoadConfigRejectsInvalidInputWithoutDisclosingSecrets(t *testing.T) {
	environment := []string{environmentUser, environmentPassword}
	for _, test := range []struct {
		name, value string
		credentials []string
	}{
		{"RABBITMQ_URL", "amqps://amqps-user:amqps-secret@example.test", []string{"amqps-user", "amqps-secret"}},
		{"RABBITMQ_URL", "https://https-user:https-secret@example.test", []string{"https-user", "https-secret"}},
		{"RABBITMQ_URL", "amqp://hostless-user:hostless-secret@/missing-host", []string{"hostless-user", "hostless-secret"}},
		// A zone written with a bare "%" does not parse, and the parser's
		// error quotes the whole URL.
		{"RABBITMQ_URL", "amqp://zone-user:zone-secret@[fe80::1%eth0]:5672/vhost", []string{"zone-user", "zone-secret"}},
		{"RABBITMQ_URL", "amqps://zone-user:zone-secret@[fe80::1%25eth0]:5671/vhost", []string{"zone-user", "zone-secret"}},
		{"BEACONCRYPT_PROVIDER_NAME", "bad:name", environment}, {"BEACONCRYPT_PROVIDER_NAME", "bad name", environment},
		{"BEACONCRYPT_RPC_TIMEOUT", "999ms", environment}, {"BEACONCRYPT_RPC_TIMEOUT", "31s", environment}, {"BEACONCRYPT_RPC_TIMEOUT", "6m", environment}, {"BEACONCRYPT_RPC_TIMEOUT", "invalid", environment},
		{"BEACONCRYPT_SERVER_KID", "-1", environment}, {"BEACONCRYPT_SERVER_KID", "18446744073709551616", environment},
		{"BEACONCRYPT_RESULT_RETENTION_SECONDS", "invalid", environment}, {"BEACONCRYPT_RESULT_RETENTION_SECONDS", "0", environment}, {"BEACONCRYPT_RESULT_RETENTION_SECONDS", "-1", environment}, {"BEACONCRYPT_RESULT_RETENTION_SECONDS", "299", environment}, {"BEACONCRYPT_RESULT_RETENTION_SECONDS", "2147483648", environment},
	} {
		t.Run(test.name+"="+test.value, func(t *testing.T) {
			configEnvironment(t)
			t.Setenv(test.name, test.value)
			_, err := LoadConfig()
			if err == nil {
				t.Fatal("invalid configuration accepted")
			}
			requireNoCredentials(t, err, test.credentials...)
		})
	}
}

func TestLoadConfigOwnsBeaconcryptMetadataAndLimits(t *testing.T) {
	configEnvironment(t)
	overrides := map[string]string{
		"BEACONCRYPT_PROVIDER_NAME": "custom-beaconcrypt", "BEACONCRYPT_RPC_TIMEOUT": "3s",
		"BEACONCRYPT_SERVER_KID": "18446744073709551615", "BEACONCRYPT_NAMESPACE": "custom_namespace", "BEACONCRYPT_RESULT_RETENTION_SECONDS": "3600",
	}
	for name, value := range overrides {
		t.Setenv(name, value)
	}
	config, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if config.Service.Name != "custom-beaconcrypt" || config.Service.RPCTimeout != 3*time.Second || config.Service.Version != Version || config.Service.Description != "Beaconcrypt cryptographic provider" || config.Engine.ServerKID != ^uint64(0) || config.Engine.Namespace != "custom_namespace" || config.Engine.ResultRetentionSeconds != 3600 {
		t.Fatalf("Beaconcrypt configuration changed: %#v", config)
	}
	expected := wire.Capabilities{APIVersion: wire.APIVersion, Schemes: []string{"beaconcrypt"}, Establishment: "single_round", SessionPersistence: "durable", MaxMessageBytes: 32 << 20, ResultRetentionSeconds: config.Engine.ResultRetentionSeconds}
	if !reflect.DeepEqual(config.Service.Capabilities, expected) {
		t.Fatalf("runtime capabilities differ from protocol configuration: %#v", config.Service.Capabilities)
	}
}

// The message limit is Beaconcrypt's complete frame bound and no setting
// changes it. BEACONCRYPT_ variables that are not settings are ignored.
func TestLoadConfigFixesMessageLimitAndIgnoresUnknownSettings(t *testing.T) {
	configEnvironment(t)
	t.Setenv("BEACONCRYPT_MAX_MESSAGE_BYTES", "8192")
	t.Setenv("BEACONCRYPT_MAX_REQUESTS", "3")
	t.Setenv("BEACONCRYPT_MAX_PROFILES", "invalid")
	t.Setenv("BEACONCRYPT_MAX_SESSIONS", "invalid")
	t.Setenv("BEACONCRYPT_STATE_ID", "invalid state")
	config, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if config.Service.Capabilities.MaxMessageBytes != 32<<20 {
		t.Fatalf("advertised message limit is %d, want the fixed 32 MiB frame bound", config.Service.Capabilities.MaxMessageBytes)
	}
}
