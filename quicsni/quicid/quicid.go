// Package quicid keeps the connection IDs of QUIC servers, each by the
// address of the server that chose it, with the host name of its
// connection, in a Table.
//
// A client whose address changes carries its connection on from the new
// address, as QUIC lets it, with short headers that tell no host name: what
// finds the host of the first datagrams from an address, to route them, as
// quicsni.Host does, finds it for such datagrams in a Table.
package quicid

import (
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
)

// DefaultSize is how many connection IDs a Table keeps if its Size is not
// set.
const DefaultSize = 16384

// maxLength is the length of the longest connection ID, see RFC 9000
// section 17.2.
const maxLength = 20

// A Table keeps the connection IDs of QUIC servers, each by the address of
// the server that chose it, with the host name of its connection.
//
// A server that makes its connection
// IDs adds each as it makes it, those that it gives the client encrypted
// later included, which a client that moves on purpose goes on with; one that
// watches the datagrams of a connection adds the ID of the server from a long
// header, with ServerID, and those that the client sends, with ClientID.
//
// One more ID than it keeps has one not used for long forgotten, as the
// CLOCK algorithm picks it: about the one used last the longest ago, in
// constant time on average, while Lookup and ClientID, which share a lock
// for reading, change nothing but a bit. Remove forgets an ID at once. The
// zero value is an empty Table that keeps DefaultSize IDs, ready to use. A
// Table must not be copied after first use.
type Table struct {
	// Size is how many IDs the table keeps; zero or negative is
	// DefaultSize. It must not be changed once the table is used.
	Size int

	mu sync.RWMutex
	// ids holds the index in slots of each ID kept.
	ids map[idKey]int32
	// slots holds the IDs kept, and those of free, of no ID.
	slots []slot
	// free holds the indexes of the slots of no ID, those of IDs removed.
	free []int32
	// hand is the index of the slot that the clock looks at next.
	hand int
	// lengths counts the IDs of each length, of every server.
	lengths map[int]int
	// servers holds, for each server with an ID kept, the length of its
	// IDs and how many are kept.
	servers map[netip.AddrPort]serverState
}

// serverState is what a Table knows of a server.
type serverState struct {
	// length is that of the ID of the server added last.
	length int
	// count is how many IDs of the server the table keeps.
	count int
}

// slot is an ID kept in a Table.
type slot struct {
	key  idKey
	host string
	// used is set, atomically, when the ID is looked up, and cleared when
	// the clock passes the slot.
	used uint32
}

// idKey is an ID of a server. The ID is an array rather than a string, so
// that making a key allocates nothing.
type idKey struct {
	server netip.AddrPort
	length uint8
	id     [maxLength]byte
}

func makeKey(server netip.AddrPort, id []byte) idKey {
	k := idKey{server: server, length: uint8(len(id))}
	copy(k.id[:], id)
	return k
}

// Add keeps id, a connection ID that the server at server chose, as one of
// a connection of host, which is kept in lower case without a trailing dot;
// one kept already is given host and marked used. It also keeps the length
// of id as that of the IDs of server, which ClientID reads them by. An empty
// id, one longer than 20 bytes, and an empty host are passed over.
func (t *Table) Add(server netip.AddrPort, id []byte, host string) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if len(id) == 0 || len(id) > maxLength || host == "" {
		return
	}
	server = unmapAddrPort(server)
	k := makeKey(server, id)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ids == nil {
		t.ids = map[idKey]int32{}
		t.lengths = map[int]int{}
		t.servers = map[netip.AddrPort]serverState{}
	}
	if i, ok := t.ids[k]; ok {
		t.slots[i].host = host
		atomic.StoreUint32(&t.slots[i].used, 1)
		s := t.servers[server]
		s.length = len(id)
		t.servers[server] = s
		return
	}
	var i int32
	switch {
	case len(t.free) > 0:
		i = t.free[len(t.free)-1]
		t.free = t.free[:len(t.free)-1]
	case len(t.slots) < t.size():
		i = int32(len(t.slots))
		t.slots = append(t.slots, slot{})
	default:
		i = t.evict()
	}
	// The slot is left unused: the clock comes to it the last.
	t.slots[i] = slot{key: k, host: host}
	t.ids[k] = i
	t.lengths[len(id)]++
	s := t.servers[server]
	s.length = len(id)
	s.count++
	t.servers[server] = s
}

// evict forgets the ID of the first slot, from the hand on, that is not
// used, clearing the used of each it passes, and returns its index. Every
// slot holds an ID.
func (t *Table) evict() int32 {
	for {
		i := t.hand
		t.hand++
		if t.hand == len(t.slots) {
			t.hand = 0
		}
		if atomic.LoadUint32(&t.slots[i].used) != 0 {
			atomic.StoreUint32(&t.slots[i].used, 0)
			continue
		}
		t.forget(int32(i))
		return int32(i)
	}
}

// Remove forgets id, a connection ID that the server at server chose, as
// when the server retires it or its connection is closed. An ID not kept is
// passed over. The length of the IDs of server is kept while any of its IDs
// is.
func (t *Table) Remove(server netip.AddrPort, id []byte) {
	if len(id) == 0 || len(id) > maxLength {
		return
	}
	k := makeKey(unmapAddrPort(server), id)
	t.mu.Lock()
	defer t.mu.Unlock()
	if i, ok := t.ids[k]; ok {
		t.forget(i)
		t.free = append(t.free, i)
	}
}

// forget forgets the ID of the slot i, and the server of the ID if it was
// its last, and clears the slot.
func (t *Table) forget(i int32) {
	k := t.slots[i].key
	t.slots[i] = slot{}
	delete(t.ids, k)
	length := int(k.length)
	if t.lengths[length]--; t.lengths[length] == 0 {
		delete(t.lengths, length)
	}
	s := t.servers[k.server]
	if s.count--; s.count == 0 {
		delete(t.servers, k.server)
	} else {
		t.servers[k.server] = s
	}
}

func (t *Table) size() int {
	if t.Size > 0 {
		return t.Size
	}
	return DefaultSize
}

// Lookup returns the host of the connection whose packet b, with a short
// header, a client sent to the server at server, and marks its connection ID
// used; "" if b has no short header or its connection ID is none kept.
func (t *Table) Lookup(server netip.AddrPort, b []byte) string {
	if !isShortHeader(b) {
		return ""
	}
	server = unmapAddrPort(server)
	t.mu.RLock()
	defer t.mu.RUnlock()
	// A short header does not tell the length of its ID: try that of the
	// server first, then every one kept.
	tried := 0
	if s, ok := t.servers[server]; ok {
		if host, ok := t.find(server, b, s.length); ok {
			return host
		}
		tried = s.length
	}
	for length := range t.lengths {
		if length == tried {
			continue
		}
		if host, ok := t.find(server, b, length); ok {
			return host
		}
	}
	return ""
}

// find returns the host of the ID of length that the short header b begins
// with, at server, and marks it used. t.mu is held, for reading at least.
func (t *Table) find(server netip.AddrPort, b []byte, length int) (string, bool) {
	if len(b) < 1+length {
		return "", false
	}
	i, ok := t.ids[makeKey(server, b[1:1+length])]
	if !ok {
		return "", false
	}
	s := &t.slots[i]
	// Most IDs looked up are used already: store only when not, so that
	// lookups of an ID on many cores do not write to the same memory.
	if atomic.LoadUint32(&s.used) == 0 {
		atomic.StoreUint32(&s.used, 1)
	}
	return s.host, true
}

// ClientID returns the connection ID of the packet b, with a short header,
// that a client sent to the server at server, by the length of the IDs of
// server that Add kept; nil if b has no short header or that length is not
// known, as when none of the IDs of server is kept. The ID is a part of b.
func (t *Table) ClientID(server netip.AddrPort, b []byte) []byte {
	if !isShortHeader(b) {
		return nil
	}
	t.mu.RLock()
	length := t.servers[unmapAddrPort(server)].length
	t.mu.RUnlock()
	if length == 0 || len(b) < 1+length {
		return nil
	}
	return b[1 : 1+length]
}

// ServerID returns the source connection ID of the packet with a long
// header, of a version other than that of Version Negotiation, that b begins
// with, and true: in a packet that a server sent, the ID it chose. It
// returns false if b begins with no such packet.
func ServerID(b []byte) ([]byte, bool) {
	// The form and fixed bits, then the version, which is not 0, that of
	// Version Negotiation.
	if len(b) < 7 || b[0]&0xc0 != 0xc0 || b[1]|b[2]|b[3]|b[4] == 0 {
		return nil, false
	}
	dstLength := int(b[5])
	if dstLength > maxLength || len(b) < 6+dstLength+1 {
		return nil, false
	}
	srcLength := int(b[6+dstLength])
	src := b[7+dstLength:]
	if srcLength > maxLength || len(src) < srcLength {
		return nil, false
	}
	return src[:srcLength], true
}

// isShortHeader reports whether b begins with a short header: the form bit
// clear and the fixed bit set.
func isShortHeader(b []byte) bool {
	return len(b) > 0 && b[0]&0xc0 == 0x40
}

func unmapAddrPort(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}
