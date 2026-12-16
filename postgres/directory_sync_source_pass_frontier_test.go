package postgres

import (
	"bytes"
	"testing"
	"time"
)

func TestDirectorySourcePassFrontierNeverRenewsOrRewinds(t *testing.T) {
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	original := directorySourcePassFrontier{connectionVersion: 4, epoch: 9, validUntil: now.Add(time.Minute), phase: directorySourcePassUsers}
	page := original
	page.cursor = bytes.Repeat([]byte{1}, 8192)
	if !validDirectorySourcePassAdvance(&original, page, now) {
		t.Fatal("bounded native Users continuation must be retainable")
	}
	for name, mutate := range map[string]func(*directorySourcePassFrontier){
		"renewed deadline":   func(f *directorySourcePassFrontier) { f.validUntil = f.validUntil.Add(time.Second) },
		"changed epoch":      func(f *directorySourcePassFrontier) { f.epoch++ },
		"changed connection": func(f *directorySourcePassFrontier) { f.connectionVersion++ },
		"oversized cursor":   func(f *directorySourcePassFrontier) { f.cursor = bytes.Repeat([]byte{1}, 8193) },
		"zero epoch":         func(f *directorySourcePassFrontier) { f.epoch = 0 },
		"skip Groups":        func(f *directorySourcePassFrontier) { f.phase, f.cursor = directorySourcePassInventoryExhausted, nil },
	} {
		t.Run(name, func(t *testing.T) {
			next := page
			mutate(&next)
			if validDirectorySourcePassAdvance(&original, next, now) {
				t.Fatal("invalid successor accepted")
			}
		})
	}
	if validDirectorySourcePassAdvance(&original, page, original.validUntil) {
		t.Fatal("expired authority renewed")
	}
	if validDirectorySourcePassAdvance(&page, page, now) {
		t.Fatal("same cursor advanced twice")
	}
	if validDirectorySourcePassAdvance(&page, original, now) {
		t.Fatal("Users cursor reset")
	}
	groups := original
	groups.phase, groups.terminal = directorySourcePassGroupsStart, []byte{2}
	if !validDirectorySourcePassAdvance(&page, groups, now) {
		t.Fatal("Users exhaustion cannot retain Groups-start terminal")
	}
	exhausted := groups
	exhausted.phase = directorySourcePassInventoryExhausted
	if !validDirectorySourcePassAdvance(&groups, exhausted, now) {
		t.Fatal("empty Groups cannot exhaust traversal")
	}
	if validDirectorySourcePassAdvance(&exhausted, groups, now) {
		t.Fatal("exhausted traversal reopened")
	}
	renewedTerminal := exhausted
	renewedTerminal.terminal = []byte{3}
	if validDirectorySourcePassAdvance(&groups, renewedTerminal, now) {
		t.Fatal("original terminal replaced at exhaustion")
	}
}

func TestDirectorySourcePassFrontierInitializationIsOptInAndOriginal(t *testing.T) {
	now := time.Now().UTC()
	first := directorySourcePassFrontier{connectionVersion: 1, epoch: 1, validUntil: now.Add(time.Minute), phase: directorySourcePassUsers}
	if !validDirectorySourcePassAdvance(nil, first, now) {
		t.Fatal("initial original rejected")
	}
	first.cursor = []byte{1}
	if validDirectorySourcePassAdvance(nil, first, now) {
		t.Fatal("initialization skipped unseen Users")
	}
}
