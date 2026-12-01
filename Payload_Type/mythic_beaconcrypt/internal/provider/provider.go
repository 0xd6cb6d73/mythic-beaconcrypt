package provider

import (
	"github.com/0xd6cb6d73/mythic-beaconcrypt/internal/engine"
	"github.com/0xd6cb6d73/mythic-beaconcrypt/internal/native"
	"github.com/0xd6cb6d73/mythic-beaconcrypt/internal/service"
	"github.com/0xd6cb6d73/mythic-beaconcrypt/internal/storage"
)

// New composes one Beaconcrypt row server per Mythic operation. Each is created
// or opened lazily by an authenticated request, never by process startup.
func New(config Config, store storage.Store) (service.Backend, error) {
	return engine.New(config.Engine, native.Factory{}, store)
}
