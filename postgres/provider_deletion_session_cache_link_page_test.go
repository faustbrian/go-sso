package postgres

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

func TestProviderDeletionSessionCacheRevocationPageLookahead(t *testing.T) {
	for _, count := range []int{0, 1, 2, 3, 64, 65} {
		limit := uint16(2)
		if count >= 64 {
			limit = 64
		}
		rows := &providerDeletionSessionCacheLinkRows{}
		for i := 1; i <= count; i++ {
			rows.links = append(rows.links, [2][]byte{cacheLinkRaw(byte(i)), cacheLinkRaw(byte(i + 100))})
		}
		links, next, err := readProviderDeletionSessionCacheRevocationLinks(rows, nil, "", limit)
		want := min(count, int(limit))
		if err != nil || len(links) != want {
			t.Fatalf("%d rows: got %d links, %v; want %d", count, len(links), err, want)
		}
		for i, link := range links {
			if link.IssuanceCommandID != cacheLinkCommand(byte(i+1)) || link.RevocationCommandID != cacheLinkCommand(byte(i+101)) {
				t.Fatalf("%d rows: wrong link at %d: %#v", count, i, link)
			}
		}
		wantNext := identity.CommandID("")
		if count > int(limit) {
			wantNext = cacheLinkCommand(byte(limit))
		}
		if next != wantNext {
			t.Fatalf("%d rows: next=%q; want %q", count, next, wantNext)
		}
	}
}

func TestProviderDeletionSessionCacheRevocationPageRejectsBrokenLinks(t *testing.T) {
	for _, tc := range []struct {
		name  string
		links [][2][]byte
		after []byte
		prior identity.CommandID
	}{
		{"short issuance", [][2][]byte{{{1}, cacheLinkRaw(101)}}, nil, ""},
		{"long issuance", [][2][]byte{{bytes.Repeat([]byte{1}, 17), cacheLinkRaw(101)}}, nil, ""},
		{"zero issuance", [][2][]byte{{make([]byte, 16), cacheLinkRaw(101)}}, nil, ""},
		{"short revocation", [][2][]byte{{cacheLinkRaw(1), {2}}}, nil, ""},
		{"zero revocation", [][2][]byte{{cacheLinkRaw(1), make([]byte, 16)}}, nil, ""},
		{"self link", [][2][]byte{{cacheLinkRaw(1), cacheLinkRaw(1)}}, nil, ""},
		{"duplicate issuance", [][2][]byte{{cacheLinkRaw(1), cacheLinkRaw(101)}, {cacheLinkRaw(1), cacheLinkRaw(102)}}, nil, ""},
		{"duplicate revocation", [][2][]byte{{cacheLinkRaw(1), cacheLinkRaw(101)}, {cacheLinkRaw(2), cacheLinkRaw(101)}}, nil, ""},
		{"descending issuance", [][2][]byte{{cacheLinkRaw(2), cacheLinkRaw(102)}, {cacheLinkRaw(1), cacheLinkRaw(101)}}, nil, ""},
		{"inclusive cursor", [][2][]byte{{cacheLinkRaw(1), cacheLinkRaw(101)}}, cacheLinkRaw(1), cacheLinkCommand(100)},
		{"before cursor", [][2][]byte{{cacheLinkRaw(1), cacheLinkRaw(101)}}, cacheLinkRaw(2), cacheLinkCommand(100)},
		{"repeated cursor revocation", [][2][]byte{{cacheLinkRaw(2), cacheLinkRaw(100)}}, cacheLinkRaw(1), cacheLinkCommand(100)},
		{"malformed lookahead", [][2][]byte{{cacheLinkRaw(1), cacheLinkRaw(101)}, {cacheLinkRaw(2), {3}}}, nil, ""},
		{"excess lookahead", [][2][]byte{{cacheLinkRaw(1), cacheLinkRaw(101)}, {cacheLinkRaw(2), cacheLinkRaw(102)}, {cacheLinkRaw(3), cacheLinkRaw(103)}}, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			links, next, err := readProviderDeletionSessionCacheRevocationLinks(&providerDeletionSessionCacheLinkRows{links: tc.links}, tc.after, tc.prior, 1)
			if links != nil || next != "" || !errors.Is(err, sso.ErrUnavailable) {
				t.Fatalf("broken link returned partial result: %#v, %q, %v", links, next, err)
			}
		})
	}
}

func TestProviderDeletionSessionCacheRevocationPageUsesRawByteOrder(t *testing.T) {
	rows := &providerDeletionSessionCacheLinkRows{links: [][2][]byte{
		{cacheLinkRaw(0x7f), cacheLinkRaw(1)},
		{cacheLinkRaw(0xd0), cacheLinkRaw(2)},
	}}
	links, next, err := readProviderDeletionSessionCacheRevocationLinks(rows, cacheLinkRaw(0x7e), cacheLinkCommand(3), 2)
	if err != nil || len(links) != 2 || next != "" || links[1].IssuanceCommandID != cacheLinkCommand(0xd0) {
		t.Fatalf("raw byte order rejected: %#v, %q, %v", links, next, err)
	}
}

func TestProviderDeletionSessionCacheRevocationPageDiscardsRowsOnFailure(t *testing.T) {
	failure := errors.New("row failure")
	for _, scan := range []bool{false, true} {
		rows := &providerDeletionSessionCacheLinkRows{links: [][2][]byte{{cacheLinkRaw(1), cacheLinkRaw(101)}}}
		if scan {
			rows.scanErr = failure
		} else {
			rows.rowErr = failure
		}
		links, next, err := readProviderDeletionSessionCacheRevocationLinks(rows, nil, "", 1)
		if links != nil || next != "" || !errors.Is(err, failure) {
			t.Fatalf("row failure returned partial result: %#v, %q, %v", links, next, err)
		}
	}
}

func cacheLinkRaw(value byte) []byte {
	return bytes.Repeat([]byte{value}, 16)
}

func cacheLinkCommand(value byte) identity.CommandID {
	return identity.CommandID(base64.RawURLEncoding.EncodeToString(cacheLinkRaw(value)))
}

type providerDeletionSessionCacheLinkRows struct {
	pgx.Rows
	links   [][2][]byte
	index   int
	scanErr error
	rowErr  error
}

func (r *providerDeletionSessionCacheLinkRows) Next() bool {
	r.index++
	return r.index <= len(r.links)
}

func (r *providerDeletionSessionCacheLinkRows) Scan(dest ...any) error {
	if r.scanErr != nil {
		return r.scanErr
	}
	*dest[0].(*[]byte) = r.links[r.index-1][0]
	*dest[1].(*[]byte) = r.links[r.index-1][1]
	return nil
}

func (r *providerDeletionSessionCacheLinkRows) Err() error { return r.rowErr }
