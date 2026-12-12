package quicid

import (
	"bytes"
	"fmt"
	"net/netip"
	"sync"
	"testing"
)

var testServer = netip.MustParseAddrPort("192.0.2.1:443")

// short returns a packet with a short header whose connection ID is id.
func short(id []byte) []byte {
	return append(append([]byte{0x41}, id...), "payload"...)
}

func TestTableAddAndLookup(t *testing.T) {
	var table Table
	id := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	table.Add(testServer, id, "Example.COM.")
	if got := table.Lookup(testServer, short(id)); got != "example.com" {
		t.Errorf("Lookup of the ID added = %q, want example.com", got)
	}
	mapped := netip.AddrPortFrom(netip.MustParseAddr("::ffff:192.0.2.1"), 443)
	if got := table.Lookup(mapped, short(id)); got != "example.com" {
		t.Errorf("Lookup at the IPv4-mapped server = %q, want example.com", got)
	}
	for name, tt := range map[string]struct {
		target netip.AddrPort
		b      []byte
	}{
		"another server": {netip.MustParseAddrPort("192.0.2.2:443"), short(id)},
		"another ID":     {testServer, short(append([]byte{9}, id[1:]...))},
		"a long header":  {testServer, append([]byte{0xc3, 0, 0, 0, 1, 8}, id...)},
		"no fixed bit":   {testServer, append([]byte{0x01}, id...)},
		"too short":      {testServer, short(id)[:4]},
		"empty":          {testServer, nil},
	} {
		if got := table.Lookup(tt.target, tt.b); got != "" {
			t.Errorf("Lookup of %s = %q, want none", name, got)
		}
	}
	// What cannot be an ID of a connection of a domain is passed over.
	table.Add(testServer, nil, "example.org")
	table.Add(testServer, make([]byte, 21), "example.org")
	table.Add(testServer, []byte{7, 7, 7, 7}, "")
	if got := table.Lookup(testServer, short([]byte{7, 7, 7, 7})); got != "" {
		t.Errorf("Lookup of an ID added without a domain = %q", got)
	}
}

func TestTableLookupTriesTheLengthsOfOtherServers(t *testing.T) {
	var table Table
	table.Add(testServer, []byte{1, 2, 3, 4}, "example.com")
	// The server's IDs are of 8 bytes now, an ID of 4 bytes still held.
	table.Add(testServer, []byte{1, 2, 3, 4, 5, 6, 7, 8}, "example.org")
	if got := table.Lookup(testServer, short([]byte{1, 2, 3, 4, 0, 0, 0, 0})); got != "example.com" {
		t.Errorf("Lookup of an ID of another length = %q, want example.com", got)
	}
}

func TestTableClientID(t *testing.T) {
	var table Table
	b := short([]byte{5, 5, 5, 5})
	if id := table.ClientID(testServer, b); id != nil {
		t.Errorf("ClientID before the length of the IDs of the server is known = %x", id)
	}
	table.Add(testServer, []byte{1, 2, 3, 4}, "example.com")
	if id := table.ClientID(testServer, b); !bytes.Equal(id, []byte{5, 5, 5, 5}) {
		t.Errorf("ClientID = %x, want 05050505", id)
	}
	if id := table.ClientID(netip.MustParseAddrPort("192.0.2.2:443"), b); id != nil {
		t.Errorf("ClientID at another server = %x", id)
	}
	if id := table.ClientID(testServer, []byte{0xc3, 0, 0, 0, 1}); id != nil {
		t.Errorf("ClientID of a long header = %x", id)
	}
}

func TestServerID(t *testing.T) {
	for _, tt := range []struct {
		name string
		b    []byte
		want string
		ok   bool
	}{
		{"initial", []byte{0xc3, 0, 0, 0, 1, 2, 9, 9, 4, 1, 2, 3, 4, 0xff}, "01020304", true},
		{"version 2", []byte{0xd3, 0x6b, 0x33, 0x43, 0xcf, 0, 2, 1, 2, 0}, "0102", true},
		{"empty ID", []byte{0xc3, 0, 0, 0, 1, 0, 0}, "", true},
		{"version negotiation", []byte{0xc0, 0, 0, 0, 0, 0, 2, 1, 2}, "", false},
		{"short header", []byte{0x41, 1, 2, 3, 4, 5, 6, 7}, "", false},
		{"cut", []byte{0xc3, 0, 0, 0, 1, 4, 9}, "", false},
		{"cut ID", []byte{0xc3, 0, 0, 0, 1, 0, 4, 1, 2}, "", false},
		{"long ID", append([]byte{0xc3, 0, 0, 0, 1, 0, 21}, make([]byte, 21)...), "", false},
	} {
		id, ok := ServerID(tt.b)
		if ok != tt.ok || fmt.Sprintf("%x", id) != tt.want {
			t.Errorf("ServerID of %s = %x, %v; want %s, %v", tt.name, id, ok, tt.want, tt.ok)
		}
	}
}

func TestTableForgetsTheOneUsedLastLongestAgo(t *testing.T) {
	table := Table{Size: 3}
	id := func(i byte) []byte { return []byte{i, i, i, i} }
	for i := byte(0); i < 3; i++ {
		table.Add(testServer, id(i), "example.com")
	}
	table.Lookup(testServer, short(id(0)))
	table.Add(testServer, id(3), "example.com")
	for i, want := range []string{"example.com", "", "example.com", "example.com"} {
		if got := table.Lookup(testServer, short(id(byte(i)))); got != want {
			t.Errorf("Lookup of ID %d = %q, want %q", i, got, want)
		}
	}
	if len(table.slots) != 3 || len(table.ids) != 3 || table.lengths[4] != 3 || table.servers[testServer].count != 3 {
		t.Errorf("%d slots, %d IDs by key, %d of length 4, %d of the server; want 3",
			len(table.slots), len(table.ids), table.lengths[4], table.servers[testServer].count)
	}
}

func TestTableForgetsAServerWithItsLastID(t *testing.T) {
	table := Table{Size: 2}
	other := netip.MustParseAddrPort("192.0.2.2:443")
	table.Add(testServer, []byte{1, 2, 3, 4}, "example.com")
	table.Add(other, []byte{1, 2, 3, 4, 5, 6, 7, 8}, "example.org")
	table.Add(other, []byte{2, 2, 3, 4, 5, 6, 7, 8}, "example.org")
	// The ID of testServer, its only one, has been forgotten: so has the
	// length of its IDs, and those of other are kept.
	if id := table.ClientID(testServer, short([]byte{1, 2, 3, 4})); id != nil {
		t.Errorf("ClientID at a server with no ID kept = %x", id)
	}
	if id := table.ClientID(other, short(make([]byte, 8))); len(id) != 8 {
		t.Errorf("ClientID at a server with IDs kept = %x, want 8 bytes", id)
	}
	if len(table.servers) != 1 {
		t.Errorf("%d servers kept, want 1", len(table.servers))
	}
}

func TestTableRemove(t *testing.T) {
	var table Table
	id := []byte{1, 2, 3, 4}
	other := []byte{5, 6, 7, 8}
	table.Add(testServer, id, "example.com")
	table.Add(testServer, other, "example.com")
	mapped := netip.AddrPortFrom(netip.MustParseAddr("::ffff:192.0.2.1"), 443)
	table.Remove(mapped, id)
	if got := table.Lookup(testServer, short(id)); got != "" {
		t.Errorf("Lookup of a removed ID = %q", got)
	}
	if got := table.Lookup(testServer, short(other)); got != "example.com" {
		t.Errorf("Lookup of an ID kept = %q, want example.com", got)
	}
	// What is not kept is passed over.
	table.Remove(testServer, id)
	table.Remove(testServer, nil)
	table.Remove(testServer, make([]byte, 21))
	table.Remove(netip.MustParseAddrPort("192.0.2.2:443"), other)
	table.Remove(testServer, other)
	if len(table.slots) != len(table.free) || len(table.ids) != 0 || len(table.lengths) != 0 || len(table.servers) != 0 {
		t.Errorf("%d slots, %d free, %d IDs by key, %d lengths, %d servers; want every slot free and none",
			len(table.slots), len(table.free), len(table.ids), len(table.lengths), len(table.servers))
	}
	if id := table.ClientID(testServer, short(other)); id != nil {
		t.Errorf("ClientID once every ID of the server is removed = %x", id)
	}
	// The zero Table can be removed from.
	var empty Table
	empty.Remove(testServer, id)
}

func TestTableReusesTheSlotsOfRemovedIDs(t *testing.T) {
	table := Table{Size: 2}
	id := func(i byte) []byte { return []byte{i, i, i, i} }
	table.Add(testServer, id(0), "example.com")
	table.Add(testServer, id(1), "example.com")
	table.Remove(testServer, id(0))
	// The slot of ID 0 is taken, and ID 1 is not forgotten for it.
	table.Add(testServer, id(2), "example.org")
	for i, want := range []string{"", "example.com", "example.org"} {
		if got := table.Lookup(testServer, short(id(byte(i)))); got != want {
			t.Errorf("Lookup of ID %d = %q, want %q", i, got, want)
		}
	}
	if len(table.slots) != 2 || len(table.free) != 0 {
		t.Errorf("%d slots, %d free; want 2 and none", len(table.slots), len(table.free))
	}
}

func TestTableConcurrent(t *testing.T) {
	table := Table{Size: 64}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 1000; i++ {
				id := []byte{byte(g), byte(i), byte(i >> 8), 1}
				switch i % 4 {
				case 0, 1:
					table.Add(testServer, id, "example.com")
				case 2:
					table.Lookup(testServer, short(id))
					table.ClientID(testServer, short(id))
				case 3:
					table.Remove(testServer, id)
				}
			}
		}(g)
	}
	wg.Wait()
	if len(table.ids) > 64 || len(table.ids)+len(table.free) != len(table.slots) {
		t.Errorf("%d IDs, %d free, %d slots", len(table.ids), len(table.free), len(table.slots))
	}
}
