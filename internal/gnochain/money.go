package gnochain

import (
	"fmt"
	"strconv"
	"strings"
)

// GasPriceDen is the floor of the ante handler's fee check: it requires
// gas_fee >= gas_wanted / GasPriceDen. The minimum fee is a RATIO of
// gas_wanted, not a flat amount, so a flat fee that clears for one ceiling is
// refused at a higher one.
const GasPriceDen = 1000

// GasFeeAt returns the fee for gasWanted at pct percent of the ante floor: 100
// is the floor itself, 1000 is ten times it. Values under 100 are raised to
// 100, because a fee under the floor is not cheaper, it is refused.
func GasFeeAt(gasWanted int64, pct int64) int64 {
	if pct < 100 {
		pct = 100
	}
	floor := (gasWanted + GasPriceDen - 1) / GasPriceDen
	return floor * pct / 100
}

// GNOT renders ugnot as a human GNOT amount, trimming trailing zeros.
func GNOT(ugnot int64) string {
	neg := ""
	if ugnot < 0 {
		neg, ugnot = "-", -ugnot
	}
	whole, frac := ugnot/1_000_000, ugnot%1_000_000
	if frac == 0 {
		return neg + strconv.FormatInt(whole, 10)
	}
	return neg + strconv.FormatInt(whole, 10) + "." +
		strings.TrimRight(fmt.Sprintf("%06d", frac), "0")
}

// ParseGNOT accepts "12", "12.5", "12500000ugnot" and returns ugnot.
func ParseGNOT(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if rest, ok := strings.CutSuffix(s, "ugnot"); ok {
		return strconv.ParseInt(strings.TrimSpace(rest), 10, 64)
	}
	whole, frac, hasFrac := strings.Cut(s, ".")
	w, err := strconv.ParseInt(whole, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("bad GNOT amount %q: %w", s, err)
	}
	total := w * 1_000_000
	if hasFrac {
		if len(frac) > 6 {
			return 0, fmt.Errorf("bad GNOT amount %q: more than 6 decimals", s)
		}
		f, err := strconv.ParseInt(frac+strings.Repeat("0", 6-len(frac)), 10, 64)
		if err != nil {
			return 0, fmt.Errorf("bad GNOT amount %q: %w", s, err)
		}
		if w < 0 {
			total -= f
		} else {
			total += f
		}
	}
	return total, nil
}
