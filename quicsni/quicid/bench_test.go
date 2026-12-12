package quicid

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// benchTable returns a table with n IDs of 8 bytes of testServer, the IDs
// 0 to n-1 in big endian.
func benchTable(n int) *Table {
	t := &Table{}
	id := make([]byte, 8)
	for i := 0; i < n; i++ {
		binary.BigEndian.PutUint64(id, uint64(i))
		t.Add(testServer, id, "example.com")
	}
	return t
}

// benchPacket returns a packet with a short header whose ID is i.
func benchPacket(i uint64) []byte {
	b := make([]byte, 1200)
	b[0] = 0x40
	binary.BigEndian.PutUint64(b[1:], i)
	return b
}

func BenchmarkAdd(b *testing.B) {
	var t Table
	id := make([]byte, 8)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		binary.BigEndian.PutUint64(id, uint64(i))
		t.Add(testServer, id, "example.com")
	}
}

func BenchmarkLookup(b *testing.B) {
	t := benchTable(10000)
	p := benchPacket(42)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if t.Lookup(testServer, p) == "" {
			b.Fatal("ID not found")
		}
	}
}

func BenchmarkLookupMiss(b *testing.B) {
	t := benchTable(10000)
	// IDs of other lengths, which a miss tries too.
	t.Add(netip.MustParseAddrPort("192.0.2.2:443"), make([]byte, 4), "example.org")
	t.Add(netip.MustParseAddrPort("192.0.2.3:443"), make([]byte, 16), "example.org")
	p := benchPacket(1 << 62)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if t.Lookup(testServer, p) != "" {
			b.Fatal("ID found")
		}
	}
}

func BenchmarkLookupParallel(b *testing.B) {
	t := benchTable(10000)
	p := benchPacket(42)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			t.Lookup(testServer, p)
		}
	})
}
