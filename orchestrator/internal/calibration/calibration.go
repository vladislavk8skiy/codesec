// Package calibration — калибровочная выборка предупреждений проекта и число
// решений, нужное для конформного порога (глава 2, подраздел 2.5).
//
// Принадлежность выборке определяется хешем (репозиторий, отпечаток), т. е. не
// зависит от оценок моделей; только решения эксперта по таким предупреждениям
// используются сервисом оценки для порога проекта. Та же функция реализована в
// ml-service/triage_mode.py; совпадение проверяется общими тестовыми векторами.
package calibration

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
)

// U — псевдослучайное число в [0; 1) для отпечатка в репозитории.
func U(repoURL, fingerprint string) float64 {
	h := sha256.Sum256([]byte(repoURL + "\n" + fingerprint))
	return float64(binary.BigEndian.Uint64(h[:8])) / math.Exp2(64)
}

// In сообщает, входит ли предупреждение в калибровочную выборку доли fraction.
func In(repoURL, fingerprint string, fraction float64) bool {
	if fingerprint == "" {
		return false
	}
	return U(repoURL, fingerprint) < fraction
}

func envFloat(name string, def float64) float64 {
	if v, err := strconv.ParseFloat(strings.TrimSpace(os.Getenv(name)), 64); err == nil && v > 0 && v <= 1 {
		return v
	}
	return def
}

// Fraction — доля калибровочной выборки (CALIBRATION_FRACTION, по умолчанию 0,25).
func Fraction() float64 { return envFloat("CALIBRATION_FRACTION", 0.25) }

// Alpha — уровень ошибки конформного порога (TRIAGE_ALPHA, по умолчанию 0,05).
func Alpha() float64 { return envFloat("TRIAGE_ALPHA", 0.05) }

// Needed — n_min(α) = min{n: ⌈(n+1)(1−α)⌉ ≤ n} (формула 2.7).
func Needed(alpha float64) int {
	n := 1
	// −1e-9 — защита от погрешности, как conformal_rank в ml-service/model.py
	for math.Ceil(float64(n+1)*(1-alpha)-1e-9) > float64(n) {
		n++
	}
	return n
}

// Mode — режим разметки из версии модели в результате оценки ("…/cold", "…/warm", "…/hot").
func Mode(modelVersion string) string {
	i := strings.LastIndex(modelVersion, "/")
	if i < 0 {
		return ""
	}
	switch m := modelVersion[i+1:]; m {
	case "cold", "warm", "hot":
		return m
	}
	return ""
}

// PrefixTrues — число истинных в калибровочном префиксе, как calibration_prefix в
// ml-service/triage_mode.py. population — отпечатки пары «проект — анализатор»
// (текущий запуск и отпечатки с окончательными решениями); decided — окончательное
// решение по отпечатку (true — истинное или «истинное, без исправления», false — ложное).
// Калибровочные отпечатки упорядочиваются по U; префикс заканчивается на первом
// отпечатке без окончательного решения.
func PrefixTrues(repoURL string, fraction float64, population []string, decided map[string]bool) int {
	seen := map[string]bool{}
	var calib []string
	for _, fp := range population {
		if !seen[fp] && In(repoURL, fp, fraction) {
			seen[fp] = true
			calib = append(calib, fp)
		}
	}
	sort.SliceStable(calib, func(i, j int) bool { return U(repoURL, calib[i]) < U(repoURL, calib[j]) })
	n := 0
	for _, fp := range calib {
		isTrue, ok := decided[fp]
		if !ok {
			break
		}
		if isTrue {
			n++
		}
	}
	return n
}
