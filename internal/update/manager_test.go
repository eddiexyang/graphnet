package update

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
)

// The process installed by an update reports that it started, and only it:
// the helper waits for that report rather than trust the supervisor's status.
func TestStartedReport(t *testing.T) {
	data := t.TempDir()
	receipt := Receipt{Name: "graphnet-agent", Executable: filepath.Join(data, "graphnet"), Data: data}
	id := model.NewID()
	install := func(phase, version string) {
		t.Helper()
		ClearStarted(data)
		j := ReadJournal(data)
		j.Status = model.UpdateStatus{RequestID: id, Version: version, Phase: phase, UpdatedAt: time.Now().UTC()}
		if err := SaveJournal(data, j); err != nil {
			t.Fatal(err)
		}
	}
	reported := func() bool {
		_, err := os.Stat(filepath.Join(data, startedFile))
		return err == nil
	}

	// The previous binary, restored or not yet replaced, does not report.
	install("installing", "v1.2.0")
	NewManager(context.Background(), receipt, "v1.1.0", nil)
	if reported() {
		t.Fatal("a binary other than the update reported its start")
	}
	if _, err := WaitStarted(data, id, 300*time.Millisecond); err == nil {
		t.Fatal("waited for a start that was never reported")
	}

	// Nor does the new binary when no update is being installed.
	install("succeeded", "v1.2.0")
	NewManager(context.Background(), receipt, "v1.2.0", nil)
	if reported() {
		t.Fatal("reported a start outside an update")
	}

	// The update reports its own process.
	install("installing", "v1.2.0")
	NewManager(context.Background(), receipt, "v1.2.0", nil)
	started, err := WaitStarted(data, id, time.Second)
	if err != nil || started.PID != os.Getpid() || !ProcessAlive(started.PID) {
		t.Fatalf("started = %+v, %v", started, err)
	}
	// A report for another request is not this one's.
	if _, err := WaitStarted(data, model.NewID(), 300*time.Millisecond); err == nil {
		t.Fatal("took another request's start")
	}
}
