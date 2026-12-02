// Package mlclient — gRPC-клиент ML-сервиса разметки предупреждений
// (контракт proto/ml_scoring.proto).
package mlclient

import (
	"context"
	"fmt"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"codesec-monitor/gen/mlscoring"
	"codesec-monitor/internal/domain"
)

// Client — клиент ML-сервиса.
type Client struct {
	conn    *grpc.ClientConn
	api     mlscoring.MLScoringServiceClient
	timeout time.Duration
}

// Dial создаёт клиент. Транспорт без TLS: сервис доступен только внутри
// развёртывания модуля (одна сеть docker compose).
func Dial(addr string, timeout time.Duration) (*Client, error) {
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, fmt.Errorf("не удалось создать gRPC-клиент ML-сервиса: %w", err)
	}
	return &Client{conn: conn, api: mlscoring.NewMLScoringServiceClient(conn), timeout: timeout}, nil
}

func (c *Client) Close() error { return c.conn.Close() }

func (c *Client) HealthCheck(ctx context.Context) (*mlscoring.HealthCheckResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	return c.api.HealthCheck(ctx, &mlscoring.HealthCheckRequest{})
}

// ScoreBatch отправляет контекст предупреждений и возвращает оценки.
func (c *Client) ScoreBatch(ctx context.Context, scanID string, findings []domain.Finding) (*mlscoring.BatchScoreResponse, error) {
	req := &mlscoring.BatchScoreRequest{ScanId: scanID, Features: make([]*mlscoring.FindingFeatures, 0, len(findings))}
	for _, f := range findings {
		req.Features = append(req.Features, Features(f))
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	resp, err := c.api.BatchScore(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("BatchScore: %w", err)
	}
	return resp, nil
}

// Features — контекст предупреждения для модели.
func Features(f domain.Finding) *mlscoring.FindingFeatures {
	return &mlscoring.FindingFeatures{
		FindingId:  f.ID,
		Analyzer:   f.Analyzer,
		RuleId:     f.RuleID,
		Message:    f.Description,
		Language:   f.Language,
		FilePath:   f.FilePath,
		FlowLength: int32(len(f.DataFlow)),
		FlowLines:  int32(f.FlowLines),
		CodeLine:   f.CodeLine,
		FlowCode:   f.FlowCode,
	}
}
