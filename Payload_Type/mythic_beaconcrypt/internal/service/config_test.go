package service

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

func configEnvironment(t *testing.T) {
	t.Helper()
	for _, name := range []string{"EXAMPLE_PROVIDER_NAME", "EXAMPLE_RPC_TIMEOUT", "OTHER_PROVIDER_NAME", "OTHER_RPC_TIMEOUT", "RABBITMQ_URL", "RABBITMQ_HOST", "RABBITMQ_PORT", "RABBITMQ_USER", "RABBITMQ_PASSWORD", "RABBITMQ_VHOST"} {
		t.Setenv(name, "")
	}
	t.Setenv("RABBITMQ_URL", "amqp://"+environmentUser+":"+url.QueryEscape(environmentPassword)+"@127.0.0.1:5672/mythic_vhost")
}

// The credentials of configEnvironment's broker URL.
const environmentUser, environmentPassword = "env-user-0b1e", "env-secret/7f3a"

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

func TestLoadConfigDefaultsAndProviderPrefix(t *testing.T) {
	configEnvironment(t)
	t.Setenv("OTHER_PROVIDER_NAME", "unrelated")
	t.Setenv("OTHER_RPC_TIMEOUT", "1s")
	config, err := LoadConfig("example", "EXAMPLE")
	if err != nil {
		t.Fatal(err)
	}
	if config.Name != "example" || config.RPCTimeout != 20*time.Second || config.Description != "" || config.Version != "" || len(config.Capabilities.Schemes) != 0 {
		t.Fatalf("transport defaults included provider-specific configuration: %#v", config)
	}
	t.Setenv("EXAMPLE_PROVIDER_NAME", "custom-provider")
	t.Setenv("EXAMPLE_RPC_TIMEOUT", "3s")
	config, err = LoadConfig("example", "EXAMPLE")
	if err != nil || config.Name != "custom-provider" || config.RPCTimeout != 3*time.Second {
		t.Fatalf("provider prefix was ignored: %#v, %v", config, err)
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
	config, err := LoadConfig("example", "EXAMPLE")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(config.AMQPURL)
	if err != nil {
		t.Fatal(err)
	}
	password, _ := parsed.User.Password()
	if parsed.Hostname() != "::1" || parsed.Port() != "5673" || parsed.User.Username() != "provider@mythic" || password != "p@ss:/?#%word" || parsed.Path != "/test space" {
		t.Fatal("broker URL changed credentials, host, or virtual host")
	}
}

// A link-local IPv6 broker carries a zone, given either as RABBITMQ_HOST or
// escaped in RABBITMQ_URL.
func TestLoadConfigKeepsZonedIPv6BrokerHost(t *testing.T) {
	configEnvironment(t)
	t.Setenv("RABBITMQ_URL", "")
	t.Setenv("RABBITMQ_HOST", "fe80::1%eth0")
	t.Setenv("RABBITMQ_PASSWORD", "zoned-secret")
	config, err := LoadConfig("example", "EXAMPLE")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(config.AMQPURL)
	if err != nil || parsed.Hostname() != "fe80::1%eth0" || parsed.Port() != "5672" {
		t.Fatalf("zoned broker host from RABBITMQ_HOST changed: %v", err)
	}
	configEnvironment(t)
	address := "amqp://zone-user:zone-secret@[fe80::1%25eth0]:5672/mythic_vhost"
	t.Setenv("RABBITMQ_URL", address)
	if config, err = LoadConfig("example", "EXAMPLE"); err != nil || config.AMQPURL != address {
		t.Fatalf("zoned RABBITMQ_URL changed: %v", err)
	}
}

// Each case asserts on the broker credentials its own environment carries.
func TestLoadConfigRejectsInvalidInputWithoutDisclosingSecrets(t *testing.T) {
	environment := []string{environmentUser, environmentPassword}
	for _, test := range []struct {
		name        string
		env         map[string]string
		credentials []string
	}{
		{"provider name with a colon", map[string]string{"EXAMPLE_PROVIDER_NAME": "bad:name"}, environment},
		{"provider name with a space", map[string]string{"EXAMPLE_PROVIDER_NAME": "bad name"}, environment},
		{"AMQPS", map[string]string{"RABBITMQ_URL": "amqps://amqps-user:amqps-secret@example.test"}, []string{"amqps-user", "amqps-secret"}},
		{"HTTPS", map[string]string{"RABBITMQ_URL": "https://https-user:https-secret@example.test"}, []string{"https-user", "https-secret"}},
		{"missing host", map[string]string{"RABBITMQ_URL": "amqp://hostless-user:hostless-secret@/missing-host"}, []string{"hostless-user", "hostless-secret"}},
		// A zone written with a bare "%" does not parse, and the parser's
		// error quotes the whole URL.
		{"unescaped IPv6 zone", map[string]string{"RABBITMQ_URL": "amqp://zone-user:zone-secret@[fe80::1%eth0]:5672/vhost"}, []string{"zone-user", "zone-secret"}},
		{"AMQPS with an IPv6 zone", map[string]string{"RABBITMQ_URL": "amqps://zone-user:zone-secret@[fe80::1%25eth0]:5671/vhost"}, []string{"zone-user", "zone-secret"}},
		{"broker parts with an invalid port", map[string]string{"RABBITMQ_URL": "", "RABBITMQ_USER": "parts-user", "RABBITMQ_PASSWORD": "parts-secret", "RABBITMQ_PORT": "not-a-port"}, []string{"parts-user", "parts-secret"}},
		{"timeout below 1s", map[string]string{"EXAMPLE_RPC_TIMEOUT": "999ms"}, environment},
		{"timeout above 30s", map[string]string{"EXAMPLE_RPC_TIMEOUT": "31s"}, environment},
		{"timeout that does not parse", map[string]string{"EXAMPLE_RPC_TIMEOUT": "invalid"}, environment},
	} {
		t.Run(test.name, func(t *testing.T) {
			configEnvironment(t)
			for name, value := range test.env {
				t.Setenv(name, value)
			}
			_, err := LoadConfig("example", "EXAMPLE")
			if err == nil {
				t.Fatal("invalid configuration accepted")
			}
			requireNoCredentials(t, err, test.credentials...)
		})
	}
}

func TestLoadConfigRequiresBrokerCredentials(t *testing.T) {
	configEnvironment(t)
	t.Setenv("RABBITMQ_URL", "")
	if _, err := LoadConfig("example", "EXAMPLE"); err == nil {
		t.Fatal("missing broker credentials accepted")
	}
}
