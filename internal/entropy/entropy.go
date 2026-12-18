package entropy

import "math"

// Shannon returns the Shannon entropy of data in bits per byte [0.0, 8.0].
func Shannon(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]uint64
	for _, b := range data {
		counts[b]++
	}
	total := float64(len(data))
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / total
		h -= p * math.Log2(p)
	}
	return h
}

type WindowPeak struct {
	Entropy float64
	Offset  uint64
}

// MaxWindow scans data with a sliding window and returns the highest entropy
// window and its relative byte offset.
func MaxWindow(data []byte, windowSize, step int) WindowPeak {
	if len(data) == 0 || windowSize <= 0 {
		return WindowPeak{}
	}
	if len(data) <= windowSize {
		return WindowPeak{Entropy: Shannon(data), Offset: 0}
	}
	if step <= 0 {
		step = windowSize / 2
		if step < 1 {
			step = 1
		}
	}
	// Cap total windows to keep scanning fast on huge installer/resource sections.
	const maxWindows = 1024
	if maxSteps := (len(data) - windowSize) / maxWindows; maxSteps > step {
		step = maxSteps
	}
	var peak WindowPeak
	for off := 0; off+windowSize <= len(data); off += step {
		e := Shannon(data[off : off+windowSize])
		if e > peak.Entropy {
			peak.Entropy = e
			peak.Offset = uint64(off)
		}
	}
	return peak
}
