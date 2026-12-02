package operations

import (
	"codesec-monitor/internal/domain"
	"context"
)

// Service is the command boundary used by the expert UI and API.
// Production implementation records an outbox event; it does not call an analyzer.
type Service interface {
	StartScan(context.Context, string, string) (string, error)
	ImportSARIF(context.Context, string, string, string, []byte) (domain.ImportResult, error)
}

// InputError — ошибка во входных данных команды (адрес репозитория, SHA).
// Интерфейс отвечает на неё кодом 400 с текстом ошибки, а не как на сбой.
type InputError struct{ Msg string }

func (e InputError) Error() string { return e.Msg }
