// Package provider composes the Beaconcrypt protocol with the generic Mythic runtime.
package provider

import (
	"errors"
	"fmt"
	"os"
	"strconv"

	"github.com/0xd6cb6d73/mythic-beaconcrypt/internal/engine"
	"github.com/0xd6cb6d73/mythic-beaconcrypt/internal/service"
	"github.com/0xd6cb6d73/mythic-beaconcrypt/internal/wire"
)

const Version = "0.3.0"

type Config struct {
	Service service.Config
	Engine  engine.Config
}

func LoadConfig() (Config, error) {
	runtime, err := service.LoadConfig("beaconcrypt", "BEACONCRYPT")
	if err != nil {
		return Config{}, err
	}
	kid, err := strconv.ParseUint(env("BEACONCRYPT_SERVER_KID", "0"), 10, 64)
	if err != nil {
		return Config{}, errors.New("invalid BEACONCRYPT_SERVER_KID")
	}
	config := Config{Service: runtime, Engine: engine.Config{Namespace: env("BEACONCRYPT_NAMESPACE", "beaconcrypt"), ServerKID: kid}}
	for _, limit := range []struct {
		name     string
		fallback int
		target   *int
	}{
		// Zero, the default, leaves sessions per operation unlimited.
		{"BEACONCRYPT_MAX_SESSIONS", 0, &config.Engine.MaxSessions},
		{"BEACONCRYPT_RESULT_RETENTION_SECONDS", 86400, &config.Engine.ResultRetentionSeconds},
	} {
		value := limit.fallback
		if raw := os.Getenv(limit.name); raw != "" {
			parsed, err := strconv.Atoi(raw)
			if err != nil || parsed <= 0 {
				return Config{}, fmt.Errorf("%s must be a positive integer", limit.name)
			}
			value = parsed
		}
		*limit.target = value
	}
	config.Service.Description = "Beaconcrypt cryptographic provider"
	config.Service.Version = Version
	config.Service.Capabilities = wire.Capabilities{APIVersion: wire.APIVersion, Schemes: engine.SupportedSchemes(), Establishment: "single_round", SessionPersistence: "durable", MaxMessageBytes: engine.MaxProviderMessageBytes, ResultRetentionSeconds: config.Engine.ResultRetentionSeconds}
	return config, nil
}

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}
