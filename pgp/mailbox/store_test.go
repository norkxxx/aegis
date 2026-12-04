package mailbox

import (
	"fmt"
	"testing"
	"time"
)

func TestCallAheadOfOfflineBacklog(t *testing.T) {
	dir := t.TempDir()
	const who = "AAAAAAAAAAAA"
	now := time.Now()
	add := func(i int, kind string, at time.Time) string {
		id := fmt.Sprintf("%032x", i)
		if err := Submit(dir, Envelope{To: who, ID: id, Kind: kind, Time: at.UnixMilli()}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	for i := 0; i < 20; i++ {
		add(i, "message", now.Add(time.Duration(i-100)*time.Second))
	}
	call := add(20, "call", now)
	control := add(21, "control", now)
	add(22, "call", now.Add(-2*time.Minute))
	out := Out(dir, who)
	if !queuedRecipients(dir)[who] || len(out) != 8 || out[0].ID != control || out[1].ID != call || out[2].Time >= out[3].Time {
		t.Fatal("control/call priority or message order")
	}
	if len(Packets(dir, "out")) != 22 {
		t.Fatal("expired call retained")
	}
}
