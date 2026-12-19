package session

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestShellReadAndClose(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not installed")
	}
	cmd := exec.Command("sh", "-c", "printf 'hello\\n'; sleep 0.05; printf 'bye\\n'")
	sh, err := newShell("shell-1", cmd, nil, 80, 24, 4096)
	if err != nil {
		t.Fatal(err)
	}
	defer sh.Close(true)

	ctx := context.Background()
	var got strings.Builder
	deadline := time.Now().Add(2 * time.Second)
	closed := false
	for time.Now().Before(deadline) {
		data, c, _, _, err := sh.Read(ctx, 100*time.Millisecond, 4096)
		if err != nil {
			t.Fatal(err)
		}
		got.WriteString(data)
		if c {
			closed = true
			break
		}
	}
	if !closed {
		t.Fatal("shell did not close")
	}
	if !strings.Contains(got.String(), "hello") || !strings.Contains(got.String(), "bye") {
		t.Fatalf("unexpected output: %q", got.String())
	}
}

func TestShellWriteAndResize(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not installed")
	}
	cmd := exec.Command("sh", "-c", "read line; echo got:$line")
	sh, err := newShell("shell-2", cmd, nil, 80, 24, 4096)
	if err != nil {
		t.Fatal(err)
	}
	defer sh.Close(true)

	if _, _, err := sh.Write("abc\n", false); err != nil {
		t.Fatal(err)
	}
	if err := sh.Resize(120, 40); err != nil {
		t.Fatal(err)
	}
	info := sh.Info()
	if info.Cols != 120 || info.Rows != 40 {
		t.Fatalf("unexpected size: %#v", info)
	}
	ctx := context.Background()
	var got strings.Builder
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		data, closed, _, _, err := sh.Read(ctx, 100*time.Millisecond, 4096)
		if err != nil {
			t.Fatal(err)
		}
		got.WriteString(data)
		if strings.Contains(got.String(), "got:abc") || closed {
			break
		}
	}
	if !strings.Contains(got.String(), "got:abc") {
		t.Fatalf("unexpected output: %q", got.String())
	}
}
