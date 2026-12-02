package artifacts

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/url"
	"path"
	"strings"

	"codesec-monitor/internal/events"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

type Store struct{ Client *minio.Client }

// ValidationError identifies a permanent reference or content-integrity failure.
// Network and object-storage availability errors retain their original types.
type ValidationError struct{ Err error }

func (e ValidationError) Error() string { return e.Err.Error() }
func (e ValidationError) Unwrap() error { return e.Err }

var kinds = map[string]map[string]bool{
	"analyzer-results": {"analyzer-sarif": true, "normalized-findings": true, "ml-scores": true},
	"business-reports": {"business-report": true, "business-report-data": true},
	"ml-models":        {"model-bundle": true, "model-calibration": true, "training-dataset": true, "training-report": true, "ml-scores": true},
}

func New(endpoint, access, secret string) (*Store, error) {
	if !strings.Contains(endpoint, "://") {
		endpoint = "http://" + endpoint
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("invalid S3 endpoint")
	}
	if access == "" || secret == "" {
		return nil, fmt.Errorf("S3 credentials are required")
	}
	client, err := minio.New(u.Host, &minio.Options{Creds: credentials.NewStaticV4(access, secret, ""), Secure: u.Scheme == "https", Region: "us-east-1", BucketLookup: minio.BucketLookupPath})
	if err != nil {
		return nil, err
	}
	return &Store{Client: client}, nil
}
func (s *Store) Ensure(ctx context.Context, buckets ...string) error {
	for _, bucket := range buckets {
		if _, ok := kinds[bucket]; !ok {
			return fmt.Errorf("unsupported bucket %q", bucket)
		}
		exists, err := s.Client.BucketExists(ctx, bucket)
		if err != nil {
			return err
		}
		if exists {
			continue
		}
		if err = s.Client.MakeBucket(ctx, bucket, minio.MakeBucketOptions{Region: "us-east-1"}); err != nil {
			exists, recheck := s.Client.BucketExists(ctx, bucket)
			if recheck != nil || !exists {
				return err
			}
		}
	}
	return nil
}
func validate(bucket, key, kind string) error {
	allowed, ok := kinds[bucket]
	if !ok || !allowed[kind] {
		return fmt.Errorf("unsupported artifact bucket/kind")
	}
	if key == "" || len(key) > 1024 || strings.HasPrefix(key, "/") || strings.ContainsRune(key, '\x00') || path.Clean(key) != key || key == "." || strings.HasPrefix(key, "../") {
		return fmt.Errorf("invalid artifact key")
	}
	return nil
}
func (s *Store) Put(ctx context.Context, bucket, prefix, kind, contentType string, data []byte) (events.Artifact, error) {
	if len(data) > 512<<20 {
		return events.Artifact{}, fmt.Errorf("artifact exceeds 512 MiB")
	}
	hash := sha256.Sum256(data)
	digest := hex.EncodeToString(hash[:])
	key := strings.TrimSuffix(prefix, "/") + "/" + digest
	if err := validate(bucket, key, kind); err != nil {
		return events.Artifact{}, err
	}
	_, err := s.Client.PutObject(ctx, bucket, key, bytes.NewReader(data), int64(len(data)), minio.PutObjectOptions{ContentType: contentType, UserMetadata: map[string]string{"sha256": digest, "artifact-kind": kind}})
	if err != nil {
		return events.Artifact{}, err
	}
	return events.Artifact{Kind: kind, Bucket: bucket, Key: key, SHA256: digest, Size: int64(len(data)), ContentType: contentType}, nil
}
func (s *Store) Get(ctx context.Context, a events.Artifact) ([]byte, error) {
	if err := validate(a.Bucket, a.Key, a.Kind); err != nil {
		return nil, ValidationError{Err: err}
	}
	digest, err := hex.DecodeString(a.SHA256)
	if err != nil || len(digest) != sha256.Size || a.Size < 0 || a.Size > 512<<20 {
		return nil, ValidationError{Err: fmt.Errorf("invalid artifact reference")}
	}
	object, err := s.Client.GetObject(ctx, a.Bucket, a.Key, minio.GetObjectOptions{})
	if err != nil {
		return nil, err
	}
	defer object.Close()
	data, err := io.ReadAll(io.LimitReader(object, a.Size+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != a.Size {
		return nil, ValidationError{Err: fmt.Errorf("artifact size mismatch")}
	}
	hash := sha256.Sum256(data)
	if !bytes.Equal(hash[:], digest) {
		return nil, ValidationError{Err: fmt.Errorf("artifact checksum mismatch")}
	}
	return data, nil
}
