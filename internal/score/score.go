package score

import (
	"sort"

	"dissect/internal/model"
)

const categoryCap = 45

// Compute calculates a 0-100 risk score with per-category diminishing returns.
// A discount is applied ONLY when IsSigned is true (cryptographically verified),
// never merely because a PE security directory entry exists.
func Compute(rep *model.Report) (int, model.Verdict) {
	if len(rep.Findings) == 0 {
		return 0, model.VerdictClean
	}

	// Sort findings by weight descending so highest signal counts first in each category.
	sorted := make([]model.Finding, len(rep.Findings))
	copy(sorted, rep.Findings)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Weight > sorted[j].Weight
	})

	catTotals := make(map[string]int)
	total := 0
	for _, f := range sorted {
		if f.Weight <= 0 {
			continue
		}
		cat := f.Category
		if cat == "" {
			cat = "general"
		}
		cur := catTotals[cat]
		if cur >= categoryCap {
			continue
		}
		add := f.Weight
		if cur > 0 {
			// Diminishing returns for repeated findings in the same category.
			add = add / 2
			if add < 1 {
				add = 1
			}
		}
		if cur+add > categoryCap {
			add = categoryCap - cur
		}
		catTotals[cat] = cur + add
		total += add
	}

	if rep.Header.IsSigned && total > 0 {
		// Only reachable after cryptographic signature verification sets IsSigned.
		total = int(float64(total) * 0.8)
	}

	if total > 100 {
		total = 100
	}
	if total < 0 {
		total = 0
	}

	return total, Band(total)
}

func Band(s int) model.Verdict {
	switch {
	case s >= 70:
		return model.VerdictHighRisk
	case s >= 40:
		return model.VerdictSuspicious
	case s >= 20:
		return model.VerdictLow
	default:
		return model.VerdictClean
	}
}
