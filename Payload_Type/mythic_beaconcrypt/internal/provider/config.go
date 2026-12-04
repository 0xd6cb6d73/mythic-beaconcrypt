// Package provider composes the Beaconcrypt protocol with the generic Mythic runtime.
package provider

import (
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"

	"github.com/0xd6cb6d73/mythic-beaconcrypt/internal/engine"
	"github.com/0xd6cb6d73/mythic-beaconcrypt/internal/service"
	wire "github.com/MythicMeta/MythicContainer/cryptoproviderstructs"
)

const Version = "0.3.0"

// maxResultRetentionSeconds is the largest retention Mythic can apply: its
// retention job reads the advertised value as a 32-bit integer, and one
// provider's larger value stops pruning for every provider.
const maxResultRetentionSeconds = math.MaxInt32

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
	retention, err := strconv.Atoi(env("BEACONCRYPT_RESULT_RETENTION_SECONDS", "86400"))
	if err != nil || retention < wire.MinResultRetentionSeconds || retention > maxResultRetentionSeconds {
		return Config{}, fmt.Errorf("BEACONCRYPT_RESULT_RETENTION_SECONDS must be an integer from %d to %d", wire.MinResultRetentionSeconds, maxResultRetentionSeconds)
	}
	config := Config{Service: runtime, Engine: engine.Config{Namespace: env("BEACONCRYPT_NAMESPACE", "beaconcrypt"), ServerKID: kid, ResultRetentionSeconds: retention}}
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
