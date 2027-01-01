package proxy

import "time"

// EnableFullAccessForTest activates temporary full access for a short custom duration in unit tests.
func (p *Proxy) EnableFullAccessForTest(dur time.Duration, labelMin int) (FullAccessState, error) {
	return p.enableFullAccessDuration(dur, labelMin)
}
