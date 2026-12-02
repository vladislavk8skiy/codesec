// Package domain содержит сущности модуля: запуск анализа (Scan) и
// предупреждение анализатора (Finding) с разметкой и оценкой ML-модели.
package domain

import "time"

// FindingType — вид анализа, давший предупреждение.
type FindingType string

const (
	FindingTypeSAST   FindingType = "SAST"   // статический анализ исходного кода
	FindingTypeSecret FindingType = "SECRET" // секреты в коде (ГОСТ Р 56939, п. 5.15)
)

// ScanStatus — статус запуска.
type ScanStatus string

const (
	ScanStatusPending   ScanStatus = "PENDING"
	ScanStatusRunning   ScanStatus = "RUNNING"
	ScanStatusCompleted ScanStatus = "COMPLETED"
	ScanStatusFailed    ScanStatus = "FAILED"
	ScanStatusPartial   ScanStatus = "PARTIAL"
)

// Scan — один запуск анализа репозитория на конкретном коммите.
type Scan struct {
	ID         string
	RepoURL    string
	CommitSHA  string
	Status     ScanStatus
	Error      string
	StartedAt  time.Time
	FinishedAt *time.Time
	// Source — как получены результаты: "scan" (модуль сам запустил
	// анализаторы) или "sarif-import" (SARIF загружен извне, например из CI).
	Source string
}

// Label — разметка предупреждения экспертом (ГОСТ Р 71207-2024, п. 5.5):
// истинное, ложное или истинное без исправления. Пустое значение — не
// размечено. «Недостаточно оснований» — промежуточное состояние, решение ещё требуется.
type Label string

const (
	LabelNone          Label = ""
	LabelTruePositive  Label = "true_positive"
	LabelFalsePositive Label = "false_positive"
	LabelWontFix       Label = "wont_fix"  // истинное, исправление не требуется
	LabelUncertain     Label = "uncertain" // недостаточно оснований для решения
)

// Valid сообщает, допустимо ли значение разметки.
func (l Label) Valid() bool {
	switch l {
	case LabelNone, LabelTruePositive, LabelFalsePositive, LabelWontFix, LabelUncertain:
		return true
	}
	return false
}

// Resolved сообщает, принято ли решение об истинности предупреждения.
func (l Label) Resolved() bool {
	return l == LabelTruePositive || l == LabelFalsePositive || l == LabelWontFix
}

// LabelSource — откуда взята разметка.
type LabelSource string

const (
	LabelSourceNone      LabelSource = ""
	LabelSourceManual    LabelSource = "manual"    // эксперт
	LabelSourceInherited LabelSource = "inherited" // перенесена из предыдущего запуска по отпечатку
	LabelSourceJuliet    LabelSource = "juliet"    // соглашения набора Juliet
)

// FlowStep — шаг пути данных от источника к стоку (SARIF codeFlows).
type FlowStep struct {
	FilePath string `json:"file_path"`
	Line     int    `json:"line"`
	Column   int    `json:"column,omitempty"`
	Message  string `json:"message,omitempty"`
	Code     string `json:"code,omitempty"` // строка исходного кода шага
}

// SourceLine — строка исходного кода с номером (окрестность предупреждения
// для просмотра экспертом, п. 8.6 ГОСТ Р 71207-2024: связь с исходным кодом).
// CalleeDef — определение функции или макроса, вызываемого из функции с предупреждением.
type CalleeDef struct {
	Kind string `json:"kind"` // function | macro
	Name string `json:"name"`
	Code string `json:"code"`
}

type SourceLine struct {
	N    int    `json:"n"`
	Text string `json:"text"`
}

// Finding — предупреждение анализатора в общей модели модуля.
type Finding struct {
	ID          string
	ScanID      string
	Type        FindingType
	RuleID      string
	Title       string
	Description string
	FilePath    string
	Line        int
	Column      int
	EndLine     int
	CWE         string
	// Уровень предупреждения по анализатору: LOW / MEDIUM / HIGH / CRITICAL.
	RawSeverity string

	// Анализатор, выдавший предупреждение (SARIF tool.driver).
	Analyzer        string
	AnalyzerVersion string
	// Язык файла с предупреждением (C, Go, ...), по расширению.
	Language string
	// Путь данных от источника к стоку; пустой, если анализатор его не выдал.
	DataFlow []FlowStep

	// Контекст предупреждения для модели разметки: строка кода и строки
	// пути данных без комментариев, число различных строк пути.
	CodeLine  string
	FlowCode  string
	FlowLines int
	// Окрестность строки предупреждения (несколько строк до и после) —
	// снимок кода на коммите запуска, для карточки предупреждения.
	CodeContext []SourceLine
	// Контекст для языковой модели разметки: функция, содержащая строку
	// предупреждения, и определения вызываемых из неё функций и макросов
	// того же файла (эвристический разбор, sarif/function_context.go).
	FunctionName    string      `json:",omitempty"`
	FunctionContext string      `json:",omitempty"`
	Callees         []CalleeDef `json:",omitempty"`
	// Calibration — предупреждение входит в калибровочную выборку проекта
	// (internal/calibration); вычисляется при показе, не хранится.
	Calibration bool `json:"-"`

	// Fingerprint — отпечаток предупреждения, устойчивый к сдвигу строк:
	// по нему сопоставляются запуски и переносится разметка (пп. 8.8–8.9).
	Fingerprint string

	// Разметка (п. 5.5) и её источник.
	Label        Label
	LabelSource  LabelSource
	LabelComment string // пояснение эксперта, в том числе причина сомнения

	// Оценка модели разметки (п. 8.6). MLScored = false — модель к
	// предупреждению неприменима или ML-сервис недоступен.
	MLScored     bool
	MLPTrue      float64 // оценка вероятности «истинное»
	MLSuggestion Label   // предложенная разметка
	ModelVersion string
	// Ответ языковой модели, давшей оценку: вердикт REAL/FALSE, уверенность 1–5
	// (0 — нет), процитированная строка и обоснование. Недоверенный текст внешней
	// модели, показывается только с экранированием. Пусто — оценку дала не языковая
	// модель или она получена до 26.11.2026. В JSON-контракты (события, артефакты,
	// обратная связь для обучения) не входит.
	LLMVerdict    string `json:"-"`
	LLMConfidence int    `json:"-"`
	LLMGuardLine  string `json:"-"`
	LLMReasoning  string `json:"-"`

	CreatedAt time.Time
}

// ScanSummary — сводка по запуску.
type ScanSummary struct {
	Total             int
	Labeled           int // принято решение; uncertain не учитывается
	Uncertain         int // эксперт пока не может принять решение
	Scored            int
	SuggestedFalse    int // модель предлагает «ложное»
	UnlabeledCritical int // нет окончательного решения, уровень HIGH или CRITICAL
}

// ImportResult acknowledges an asynchronous SARIF import.
type ImportResult struct {
	ScanID    string
	Findings  int
	Inherited int
}
