package gnochain

import (
	"context"
	"strings"
	"time"
)

// Live reports whether pkgPath is serving on the chain right now.
//
// vm/qfile answers for the live blob alone. On a chain whose
// code_submission_policy is "inert", a successful MsgAddPackage means the bytes
// are PARKED until an approver enables them, and qfile says "is not available"
// until then. A package that is not there yet is (false, nil); only a chain
// that would not answer at all is an error.
func (c *Client) Live(pkgPath string) (bool, error) {
	data, err := c.ABCI("vm/qfile", pkgPath)
	if err != nil {
		if IsNotAvailable(err) {
			return false, nil
		}
		return false, err
	}
	return len(strings.TrimSpace(string(data))) > 0, nil
}

// IsNotAvailable matches the chain's "this package is not serving" refusal,
// by its sentence and by its error type.
func IsNotAvailable(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "is not available") ||
		strings.Contains(s, "InvalidPackageError") ||
		strings.Contains(s, "invalid package")
}

// WaitLive polls until pkgPath serves, or timeout runs out. A timeout is not
// an error: the upload succeeded, and whether the approver acts is a separate
// fact.
func (c *Client) WaitLive(ctx context.Context, pkgPath string, timeout, interval time.Duration) (time.Duration, bool, error) {
	if interval <= 0 {
		interval = 2 * time.Second
	}
	start := time.Now()
	deadline := start.Add(timeout)
	for {
		live, err := c.Live(pkgPath)
		if err != nil {
			return time.Since(start), false, err
		}
		if live {
			return time.Since(start), true, nil
		}
		if !time.Now().Add(interval).Before(deadline) {
			return time.Since(start), false, nil
		}
		select {
		case <-ctx.Done():
			return time.Since(start), false, ctx.Err()
		case <-time.After(interval):
		}
	}
}
