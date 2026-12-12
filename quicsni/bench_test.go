package quicsni

import (
	"bytes"
	"net"
	"testing"
)

// The benchmarks read from memory, so they measure the parser and nothing
// else. On a connection every call of Read is a system call on top of that,
// which is why the number of calls is reported as reads/op.

func BenchmarkHost(b *testing.B) {
	// the sample packet of RFC 9001
	b.Run("one datagram", func(b *testing.B) {
		benchHost(b, quicTestdata(b, "rfc9001.hex"), "example.com")
	})
	// Chrome, which sends a post-quantum key share and cuts its
	// ClientHello into pieces that it sends in a random order.
	b.Run("two datagrams", func(b *testing.B) {
		benchHost(b, quicTestdata(b, "chrome.hex")[:2], "example.org")
	})
}

func BenchmarkHostNotQUIC(b *testing.B) {
	// most datagrams of other protocols are too small for an Initial packet
	b.Run("small datagram", func(b *testing.B) {
		benchHost(b, [][]byte{make([]byte, 100)}, "")
	})
	b.Run("large datagram", func(b *testing.B) {
		benchHost(b, [][]byte{make([]byte, quicMinInitialDatagram)}, "")
	})
	// a packet of a QUIC connection that is under way
	b.Run("short header", func(b *testing.B) {
		benchHost(b, [][]byte{bytes.Repeat([]byte{0x40}, quicMinInitialDatagram)}, "")
	})
}

func benchHost(b *testing.B, datagrams [][]byte, want string) {
	reader := &datagramReader{t: b, datagrams: datagrams}

	b.ReportAllocs()
	b.ResetTimer()
	reads := 0
	for i := 0; i < b.N; i++ {
		reader.reads = 0
		got, err := Host(reader)
		if got != want || (err == nil) != (want != "") {
			b.Fatalf("want %q, got %q, %v", want, got, err)
		}
		reads += reader.reads
	}
	b.ReportMetric(float64(reads)/float64(b.N), "reads/op")
}

func BenchmarkMux(b *testing.B) {
	chrome := quicTestdata(b, "chrome.hex")
	// a client whose ClientHello comes in two datagrams
	b.Run("two datagrams", func(b *testing.B) {
		benchMux(b, chrome[:2])
	})
	// a client that sends the first part of its ClientHello again and
	// again, until the Mux gives up on it
	b.Run("incomplete", func(b *testing.B) {
		datagrams := make([][]byte, maxQUICDatagrams)
		for i := range datagrams {
			datagrams[i] = chrome[0]
		}
		benchMux(b, datagrams)
	})
}

// benchMux hands the datagrams of one connection to a Mux, as Serve does,
// once per iteration.
func benchMux(b *testing.B, datagrams [][]byte) {
	mux := NewMux(nil)
	route := mux.NewRoute()
	pick := func(string) *Route { return route }
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, d := range datagrams {
			mux.datagram(quicPacket{data: d, addr: addr}, pick)
		}
		b.StopTimer()
		for id, s := range mux.sessions {
			if s.sniffer != nil {
				s.sniffer.release()
			}
			delete(mux.sessions, id)
		}
		mux.pending, mux.routed = sessionQueue{}, sessionQueue{}
		for len(route.queue) > 0 {
			<-route.queue
		}
		b.StartTimer()
	}
}
