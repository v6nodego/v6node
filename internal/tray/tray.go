package tray

import "context"

// StateColor controls the System Tray status indicator icon.
type StateColor int

const (
	StateRed StateColor = iota
	StateYellow
	StateGreen
)

// Snapshot describes the current state shown in the Windows System Tray tooltip & popup menu.
type Snapshot struct {
	Color       StateColor
	Tooltip     string
	StatusLine  string
	NetworkLine string
	TrafficLine string
	HubURL      string
	DataDir     string
	QuitLabel   string
}

// Callbacks connects the pure-Go System Tray UI to the local Exit Service (in-process or over loopback socket).
type Callbacks struct {
	FetchStatus   func(ctx context.Context) Snapshot
	OnProbeIPv6   func(ctx context.Context) string
	OnCheckUpdate func(ctx context.Context) string
	OnUninstall   func() (cancelled bool, err error)
	OnQuit        func()
}
