package source

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

func TestExactCommitFormats(t *testing.T) {
	data, err := os.ReadFile("../sarif/testdata/clang.sarif")
	if err != nil {
		t.Fatal(err)
	}
	sha1hash := sha1.Sum(data)
	sha256hash := sha256.Sum256(data)
	valid := []string{hex.EncodeToString(sha1hash[:]), hex.EncodeToString(sha256hash[:])}
	for _, value := range valid {
		if !ValidCommit(value) || !ValidCommit(strings.ToUpper(value)) {
			t.Fatalf("complete digest rejected: %s", value)
		}
	}
	for _, value := range []string{valid[0][:39], valid[0] + "a", valid[1][:63], valid[1] + "a", strings.Repeat("x", 40), "HEAD", "--help"} {
		if ValidCommit(value) {
			t.Fatalf("non-commit accepted: %s", value)
		}
	}
}

func TestRepositoryCredentialsAndProtocolsRejected(t *testing.T) {
	for _, repo := range []string{"file:///tmp/repo", "https://oauth2:secret@gitlab.example/repo.git", "ssh://git@gitlab.example/repo.git"} {
		if _, err := command(context.Background(), repo, "--version"); err == nil {
			t.Fatalf("unsafe repository URL accepted: %s", repo)
		}
	}
}
