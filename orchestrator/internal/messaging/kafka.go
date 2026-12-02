package messaging

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"strconv"
	"time"

	"codesec-monitor/internal/durable"
	"codesec-monitor/internal/events"
	"github.com/segmentio/kafka-go"
)

type Bus struct {
	Brokers []string
	Writer  *kafka.Writer
}

func New(brokers []string) *Bus {
	return &Bus{Brokers: brokers, Writer: &kafka.Writer{Addr: kafka.TCP(brokers...), Balancer: &kafka.Hash{}, RequiredAcks: kafka.RequireAll, WriteTimeout: 10 * time.Second, ReadTimeout: 10 * time.Second, AllowAutoTopicCreation: false}}
}
func (b *Bus) Close() error { return b.Writer.Close() }
func (b *Bus) Send(ctx context.Context, e events.Event) error {
	if err := e.Validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if len(raw) > 1<<20 {
		return fmt.Errorf("event exceeds 1 MiB; use S3 artifact")
	}
	return b.Writer.WriteMessages(ctx, kafka.Message{Topic: e.Type, Key: []byte(e.CorrelationID), Value: raw, Time: e.OccurredAt})
}
func (b *Bus) Init(ctx context.Context) error {
	if len(b.Brokers) == 0 || b.Brokers[0] == "" {
		return fmt.Errorf("Kafka broker is required")
	}
	conn, err := kafka.DialContext(ctx, "tcp", b.Brokers[0])
	if err != nil {
		return err
	}
	defer conn.Close()
	controller, err := conn.Controller()
	if err != nil {
		return err
	}
	admin, err := kafka.DialContext(ctx, "tcp", net.JoinHostPort(controller.Host, strconv.Itoa(controller.Port)))
	if err != nil {
		return err
	}
	defer admin.Close()
	configs := make([]kafka.TopicConfig, 0, len(events.Topics))
	for _, topic := range events.Topics {
		configs = append(configs, kafka.TopicConfig{Topic: topic, NumPartitions: 3, ReplicationFactor: 1, ConfigEntries: []kafka.ConfigEntry{{ConfigName: "retention.ms", ConfigValue: "1209600000"}, {ConfigName: "max.message.bytes", ConfigValue: "2097152"}}})
	}
	return admin.CreateTopics(configs...)
}
func (b *Bus) Consume(ctx context.Context, conn *sql.DB, group string, topics []string) error {
	reader := kafka.NewReader(kafka.ReaderConfig{Brokers: b.Brokers, GroupID: group, GroupTopics: topics, MinBytes: 1, MaxBytes: 2 << 20, MaxWait: time.Second, CommitInterval: 0, StartOffset: kafka.FirstOffset})
	defer reader.Close()
	for ctx.Err() == nil {
		record, err := reader.FetchMessage(ctx)
		if err != nil {
			return err
		}
		var event events.Event
		invalid := json.Unmarshal(record.Value, &event)
		if invalid == nil {
			invalid = event.Validate()
		}
		if invalid == nil && event.Type != record.Topic {
			invalid = fmt.Errorf("topic/envelope mismatch")
		}
		if invalid != nil {
			if err := durable.RejectRecord(ctx, conn, record.Topic, record.Partition, record.Offset, record.Value, invalid); err != nil {
				return err
			}
			log.Printf("quarantined Kafka record %s/%d/%d: %v", record.Topic, record.Partition, record.Offset, invalid)
		} else if err := durable.Accept(ctx, conn, record.Topic, event); err != nil {
			return err
		}
		// Both valid and rejected messages are acknowledged only after durable storage.
		if err := reader.CommitMessages(ctx, record); err != nil {
			return err
		}
	}
	return ctx.Err()
}
func (b *Bus) Run(ctx context.Context, conn *sql.DB, group string, topics []string, handler func(context.Context, events.Event) error) {
	go durable.Publish(ctx, conn, b.Send)
	go durable.Process(ctx, conn, handler)
	go func() {
		for ctx.Err() == nil {
			if err := b.Consume(ctx, conn, group, topics); err != nil && ctx.Err() == nil {
				log.Printf("Kafka consumer %s: %v", group, err)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
	}()
}
