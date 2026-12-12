package quicsni

import (
	"bytes"
	"testing"

	"github.com/wzshiming/sni/internal/testutil"
)

func TestPeekHost(t *testing.T) {
	datagrams := quicTestdata(t, "chrome.hex")[:2]
	later := []byte("a later datagram")
	notQUIC := []byte("not quic")

	tests := []struct {
		name      string
		datagrams [][]byte
		want      string
		wantErr   error
		// read is the number of datagrams that Host reads.
		read int
	}{
		{name: "client hello", datagrams: [][]byte{datagrams[0], datagrams[1], later}, want: "example.org", read: 2},
		{name: "not quic", datagrams: [][]byte{notQUIC, later}, wantErr: ErrNotQUIC, read: 1},
		{name: "empty datagram", datagrams: [][]byte{{}, later}, wantErr: ErrNotQUIC, read: 1},
		{name: "nothing", datagrams: nil, wantErr: testutil.ErrAny, read: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &datagramReader{t: t, datagrams: tt.datagrams}
			got, peeked, err := PeekHost(r)
			testutil.CheckResult(t, got, err, tt.want, tt.wantErr)
			if len(peeked) != tt.read || r.reads != tt.read {
				t.Fatalf("want %d datagrams, got %d of %d read", tt.read, len(peeked), r.reads)
			}
			for i, datagram := range peeked {
				if want := tt.datagrams[i]; !bytes.Equal(datagram, want) {
					t.Errorf("datagram %d: want %d bytes %.16q, got %d bytes %.16q", i, len(want), want, len(datagram), datagram)
				}
			}

			// What the parser read once can be parsed again.
			got2, err2 := quicHost(t, peeked...)
			if got2 != got || (err2 == nil) != (err == nil) {
				t.Errorf("first: %q, %v; again: %q, %v", got, err, got2, err2)
			}
		})
	}
}
