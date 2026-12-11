package sni

import (
	"errors"
	"testing"
)

// errAny is used in test tables to accept any non-nil error.
var errAny = errors.New("any error")

func checkResult(t *testing.T, got string, err error, want string, wantErr error) {
	t.Helper()
	switch {
	case wantErr == nil:
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != want {
			t.Fatalf("want %q, got %q", want, got)
		}
	case err == nil:
		t.Fatalf("want error %v, got host %q", wantErr, got)
	case wantErr != errAny && !errors.Is(err, wantErr):
		t.Fatalf("want error %v, got %v", wantErr, err)
	case got != "":
		t.Fatalf("want empty host with error, got %q", got)
	}
}
