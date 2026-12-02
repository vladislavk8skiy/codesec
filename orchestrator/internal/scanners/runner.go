package scanners

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// runCapture запускает внешнюю команду и возвращает её stdout. Анализаторы
// по соглашению завершаются кодом 1, если находки
// были обнаружены (это не ошибка выполнения), поэтому допустимыми кодами
// возврата считаются как 0, так и 1 — фактический результат определяется
// по содержимому JSON, а не по exit code.
func runCapture(ctx context.Context, name string, args ...string) ([]byte, error) {
	if _, err := exec.LookPath(name); err != nil {
		return nil, fmt.Errorf("сканер %q не найден в PATH: %w", name, err)
	}

	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err != nil {
		if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
			code := exitErr.ExitCode()
			if code == 1 {
				// находки есть — не ошибка выполнения
				return stdout.Bytes(), nil
			}
			return nil, fmt.Errorf("%s завершился с кодом %d: %s", name, code, stderr.String())
		}
		return nil, fmt.Errorf("не удалось выполнить %s: %w (stderr: %s)", name, err, stderr.String())
	}
	return stdout.Bytes(), nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	if len(s) > 120 {
		return s[:120] + "..."
	}
	return s
}
