package core

import "testing"

func TestEventArchiveLimitConfiguration(t *testing.T) {
	t.Setenv("INCIDENT_EVENT_ARCHIVE_LIMIT_BYTES", "536870912")
	if got := retentionPolicy().ArchiveLimitBytes; got != 536870912 {
		t.Fatalf("configured archive limit = %d", got)
	}
	t.Setenv("INCIDENT_EVENT_ARCHIVE_LIMIT_BYTES", "1")
	if got := retentionPolicy().ArchiveLimitBytes; got != 100*1024*1024 {
		t.Fatalf("invalid archive limit = %d", got)
	}
}
