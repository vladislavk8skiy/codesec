// Package compare сравнивает результаты двух запусков анализа по отпечаткам
// предупреждений (ГОСТ Р 71207-2024, п. 8.9).
package compare

import "codesec-monitor/internal/domain"

// Result — итог сравнения запуска head с базовым запуском base.
type Result struct {
	// New — предупреждения, которых не было в base.
	New []domain.Finding
	// Fixed — предупреждения base, исчезнувшие в head.
	Fixed []domain.Finding
	// Unchanged — предупреждения head, совпавшие с base по отпечатку.
	Unchanged []domain.Finding
	// HiddenFalsePositives — сколько совпавших предупреждений размечены как
	// ложные и не показываются эксперту повторно.
	HiddenFalsePositives int
}

// Diff сопоставляет предупреждения по отпечатку. Предупреждения без
// отпечатка считаются новыми: сопоставить их нельзя.
func Diff(base, head []domain.Finding) Result {
	baseByFP := make(map[string]domain.Finding, len(base))
	for _, f := range base {
		if f.Fingerprint != "" {
			baseByFP[f.Fingerprint] = f
		}
	}
	var res Result
	seen := make(map[string]bool, len(head))
	for _, f := range head {
		if f.Fingerprint == "" {
			res.New = append(res.New, f)
			continue
		}
		seen[f.Fingerprint] = true
		if _, ok := baseByFP[f.Fingerprint]; !ok {
			res.New = append(res.New, f)
			continue
		}
		if f.Label == domain.LabelFalsePositive {
			res.HiddenFalsePositives++
			continue
		}
		res.Unchanged = append(res.Unchanged, f)
	}
	for _, f := range base {
		if f.Fingerprint != "" && !seen[f.Fingerprint] {
			res.Fixed = append(res.Fixed, f)
		}
	}
	return res
}
