//go:build !linux

package sensor

import (
	"context"
	"errors"
	"log/slog"

	"github.com/devsoftx/local-firewall-agent/internal/event"
)

// Live capture needs Linux AF_PACKET. This stub keeps the package building
// elsewhere for development with --pcap.
type Live struct {
	Interface string
	Config    Config
	Clock     event.Clock
	IDs       event.IDGenerator
	Internal  *InternalSet
	Logger    *slog.Logger
	Alive     func()
	Started   func()
	statsBox
}

// Run always fails off Linux.
func (l *Live) Run(context.Context, chan<- event.Event) error {
	return errors.New("live capture needs Linux (AF_PACKET); use --pcap")
}
