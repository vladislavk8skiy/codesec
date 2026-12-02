package artifacts

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/minio/minio-go/v7"
)

func TestSARIFArtifactRoundTrip(t *testing.T) {
	endpoint := os.Getenv("S3_TEST_ENDPOINT")
	if endpoint == "" {
		t.Skip("S3_TEST_ENDPOINT is required for real object-store test")
	}
	store, err := New(endpoint, os.Getenv("S3_TEST_ACCESS_KEY"), os.Getenv("S3_TEST_SECRET_KEY"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err = store.Ensure(ctx, "analyzer-results"); err != nil {
		t.Fatal(err)
	}
	report, err := os.ReadFile("../sarif/testdata/clang.sarif")
	if err != nil {
		t.Fatal(err)
	}
	prefix := "integration-tests/" + uuid.NewString()
	t.Cleanup(func() {
		for object := range store.Client.ListObjects(context.Background(), "analyzer-results", minio.ListObjectsOptions{Prefix: prefix + "/", Recursive: true}) {
			if object.Err != nil {
				t.Errorf("list test artifacts: %v", object.Err)
				break
			}
			if err := store.Client.RemoveObject(context.Background(), "analyzer-results", object.Key, minio.RemoveObjectOptions{}); err != nil {
				t.Errorf("remove test artifact: %v", err)
			}
		}
	})
	ref, err := store.Put(ctx, "analyzer-results", prefix, "analyzer-sarif", "application/sarif+json", report)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := store.Get(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(actual, report) {
		t.Fatal("native SARIF changed in storage")
	}
	again, err := store.Put(ctx, "analyzer-results", prefix, "analyzer-sarif", "application/sarif+json", report)
	if err != nil {
		t.Fatal(err)
	}
	if ref != again {
		t.Fatal("same artifact did not retain a stable reference")
	}
	wrong := ref
	wrong.SHA256 = strings.Repeat("0", 64)
	if _, err = store.Get(ctx, wrong); err == nil {
		t.Fatal("checksum mismatch accepted")
	}
	wrong = ref
	wrong.Size--
	if _, err = store.Get(ctx, wrong); err == nil {
		t.Fatal("size mismatch accepted")
	}
	wrong = ref
	wrong.Bucket = "business-reports"
	if _, err = store.Get(ctx, wrong); err == nil {
		t.Fatal("cross-kind reference accepted")
	}
	if _, err = store.Put(ctx, "analyzer-results", "../outside", "analyzer-sarif", "application/sarif+json", report); err == nil {
		t.Fatal("traversal artifact prefix accepted")
	}
}
