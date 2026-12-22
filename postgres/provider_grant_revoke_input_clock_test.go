package postgres

import (
	"testing"
	"time"
)

func TestProviderGrantRevokeInputJudgesStartOnApplicationAndDeadlineOnDatabase(t *testing.T) {
	started := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	until := started.Add(10 * time.Second)
	valid := providerGrantRevokeInput{StartedAt: started, ValidUntil: until}
	for _, tc := range []struct {
		name          string
		input         providerGrantRevokeInput
		app, database time.Time
		admit         bool
	}{
		{name: "database at deadline", input: valid, app: until.Add(-time.Millisecond), database: until},
		{name: "database past deadline", input: valid, app: until.Add(-time.Millisecond), database: until.Add(time.Millisecond)},
		{name: "application before start", input: valid, app: started.Add(-time.Nanosecond), database: started.Add(time.Second)},
		{name: "application at deadline", input: valid, app: until, database: started.Add(time.Second)},
		{name: "application past deadline", input: valid, app: until.Add(time.Millisecond), database: started.Add(time.Second)},
		{name: "application at start", input: valid, app: started, database: started.Add(time.Millisecond), admit: true},
		{name: "database trails start", input: valid, app: started.Add(time.Millisecond), database: started.Add(-11 * time.Millisecond), admit: true},
		{name: "database leads application before deadline", input: valid, app: started.Add(time.Millisecond), database: started.Add(time.Second), admit: true},
		{name: "zero start", input: providerGrantRevokeInput{ValidUntil: until}, app: started.Add(time.Millisecond), database: started.Add(time.Millisecond)},
		{name: "deadline beyond start window", input: providerGrantRevokeInput{StartedAt: started, ValidUntil: started.Add(20*time.Second + time.Nanosecond)},
			app: started.Add(time.Millisecond), database: started.Add(time.Millisecond)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.input.validAtDatabase(tc.app, tc.database); got != tc.admit {
				t.Fatalf("validAtDatabase(app=%s, database=%s) = %t, want %t", tc.app.Sub(started), tc.database.Sub(started), got, tc.admit)
			}
		})
	}
}
