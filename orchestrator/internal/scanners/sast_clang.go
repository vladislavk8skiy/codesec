package scanners

import (
	"context"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"codesec-monitor/internal/domain"
)

// ClangScanner — адаптер Clang Static Analyzer для C. Каждый файл *.c
// анализируется отдельно (clang --analyze, вывод SARIF), как при подготовке
// обучающего набора. Каталоги репозитория с заголовочными файлами
// передаются как -I. Сборочная система проекта не используется: файлы,
// которым нужны внешние заголовки или макросы сборки, могут не
// проанализироваться — они пропускаются с записью в журнал.
type ClangScanner struct {
	Checkers    string        // доп. проверки через запятую
	FileTimeout time.Duration // ограничение на файл
}

func NewClangScanner(checkers string) *ClangScanner {
	return &ClangScanner{Checkers: checkers, FileTimeout: 2 * time.Minute}
}

func (s *ClangScanner) Name() string             { return "clang" }
func (s *ClangScanner) Type() domain.FindingType { return domain.FindingTypeSAST }

func (s *ClangScanner) Scan(ctx context.Context, scanID, repoPath string) ([]domain.Finding, error) {
	if _, err := exec.LookPath("clang"); err != nil {
		return nil, fmt.Errorf("clang не найден в PATH: %w", err)
	}
	files, incDirs, err := cSources(repoPath)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, nil
	}
	out, err := os.MkdirTemp("", "clang-sarif-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(out)

	args := []string{"--analyze", "-Xanalyzer", "-analyzer-output=sarif"}
	if s.Checkers != "" {
		args = append(args, "-Xclang", "-analyzer-checker="+s.Checkers)
	}
	for _, d := range incDirs {
		args = append(args, "-I", d)
	}

	type result struct {
		findings []domain.Finding
		failed   bool
	}
	results := make([]result, len(files))
	sem := make(chan struct{}, runtime.NumCPU())
	var wg sync.WaitGroup
	for i, f := range files {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, f string) {
			defer wg.Done()
			defer func() { <-sem }()
			sarifPath := filepath.Join(out, fmt.Sprintf("%d.sarif", i))
			fctx, cancel := context.WithTimeout(ctx, s.FileTimeout)
			defer cancel()
			cmd := exec.CommandContext(fctx, "clang", append(append([]string{}, args...), "-o", sarifPath, f)...)
			cmd.Dir = repoPath
			if outb, err := cmd.CombinedOutput(); err != nil {
				log.Printf("scan %s: clang %s: %v: %s", scanID, rel(repoPath, f), err, firstLine(string(outb)))
				results[i].failed = true
			}
			data, err := os.ReadFile(sarifPath)
			if err != nil {
				return
			}
			fs, err := FromSARIF(data, scanID, repoPath, repoPath)
			if err != nil {
				log.Printf("scan %s: SARIF clang для %s: %v", scanID, rel(repoPath, f), err)
				return
			}
			results[i].findings = fs
		}(i, f)
	}
	wg.Wait()

	// Предупреждение в заголовочном файле приходит от каждого файла *.c,
	// который его включает: одинаковые отпечатки сводятся к одному.
	var all []domain.Finding
	seen := map[string]bool{}
	failed, dups := 0, 0
	for _, r := range results {
		for _, f := range r.findings {
			if seen[f.Fingerprint] {
				dups++
				continue
			}
			seen[f.Fingerprint] = true
			all = append(all, f)
		}
		if r.failed {
			failed++
		}
	}
	log.Printf("scan %s: clang проанализировал %d файлов C, с ошибками %d; повторов из заголовков убрано %d",
		scanID, len(files), failed, dups)
	return all, nil
}

// cSources — файлы *.c и каталоги с *.h (относительно корня — абсолютные пути).
func cSources(root string) (files, incDirs []string, err error) {
	dirs := map[string]bool{}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		switch strings.ToLower(filepath.Ext(p)) {
		case ".c":
			files = append(files, p)
		case ".h":
			dirs[filepath.Dir(p)] = true
		}
		return nil
	})
	for d := range dirs {
		incDirs = append(incDirs, d)
	}
	sort.Strings(files)
	sort.Strings(incDirs)
	return files, incDirs, err
}

func rel(root, p string) string {
	if r, err := filepath.Rel(root, p); err == nil {
		return r
	}
	return p
}
