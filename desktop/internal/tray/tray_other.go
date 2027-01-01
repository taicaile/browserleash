//go:build !darwin

package tray

type noopManager struct{}

func newPlatformManager() Manager {
	return &noopManager{}
}

func (*noopManager) Start(Callbacks) {}
func (*noopManager) Update(State)    {}
func (*noopManager) Stop()           {}
