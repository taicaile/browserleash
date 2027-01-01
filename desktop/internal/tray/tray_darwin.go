//go:build darwin

package tray

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#cgo LDFLAGS: -framework Cocoa
#include <stdlib.h>

extern void cdpproxy_tray_start(void);
extern void cdpproxy_tray_update(
	const char *statusLine,
	const char *proxyLabel,
	int proxyEnabled,
	const char *pauseLabel,
	int pauseEnabled,
	const char *tooltip,
	int paused,
	int running,
 int keepProtected
);
extern void cdpproxy_tray_stop(void);
*/
import "C"

import (
	"sync"
	"unsafe"
)

var darwinFence CallbackFence

//export cdpproxyTrayOnShow
func cdpproxyTrayOnShow() {
	darwinFence.Dispatch(ActionShow)
}

//export cdpproxyTrayOnStartProxy
func cdpproxyTrayOnStartProxy() {
	darwinFence.Dispatch(ActionStartProxy)
}

//export cdpproxyTrayOnStopProxy
func cdpproxyTrayOnStopProxy() {
	darwinFence.Dispatch(ActionStopProxy)
}

//export cdpproxyTrayOnPauseAI
func cdpproxyTrayOnPauseAI() {
	darwinFence.Dispatch(ActionPauseAI)
}

//export cdpproxyTrayOnResumeAI
func cdpproxyTrayOnResumeAI() {
	darwinFence.Dispatch(ActionResumeAI)
}

//export cdpproxyTrayOnRestoreAndQuit
func cdpproxyTrayOnRestoreAndQuit() {
	darwinFence.Dispatch(ActionRestoreAndQuit)
}

//export cdpproxyTrayOnQuit
func cdpproxyTrayOnQuit() {
	darwinFence.Dispatch(ActionQuit)
}

type darwinManager struct {
	mu      sync.Mutex
	started bool
}

func newPlatformManager() Manager {
	return &darwinManager{}
}

func (m *darwinManager) Start(cb Callbacks) {
	darwinFence.Bind(cb)

	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return
	}
	m.started = true
	m.mu.Unlock()

	C.cdpproxy_tray_start()
}

func (m *darwinManager) Update(st State) {
	m.mu.Lock()
	started := m.started
	m.mu.Unlock()
	if !started {
		return
	}

	labels := FormatLabels(st)
	cStatus := C.CString(labels.StatusLine)
	cProxy := C.CString(labels.ProxyLabel)
	cPause := C.CString(labels.PauseLabel)
	cTip := C.CString(labels.Tooltip)
	defer C.free(unsafe.Pointer(cStatus))
	defer C.free(unsafe.Pointer(cProxy))
	defer C.free(unsafe.Pointer(cPause))
	defer C.free(unsafe.Pointer(cTip))

	C.cdpproxy_tray_update(
		cStatus,
		cProxy,
		boolToCInt(labels.ProxyEnabled),
		cPause,
		boolToCInt(labels.PauseEnabled),
		cTip,
		boolToCInt(st.Paused),
		boolToCInt(st.Running),
		boolToCInt(st.KeepProtected),
	)
}

func (m *darwinManager) Stop() {
	// Fence and drain all callbacks BEFORE removing the NSStatusItem.
	darwinFence.Close()

	m.mu.Lock()
	if !m.started {
		m.mu.Unlock()
		return
	}
	m.started = false
	m.mu.Unlock()

	C.cdpproxy_tray_stop()
}

func boolToCInt(b bool) C.int {
	if b {
		return 1
	}
	return 0
}
