package quicsni

import (
	"errors"
	"testing"

	"github.com/wzshiming/sni/internal/testutil"
)

func FuzzHost(f *testing.F) {
	f.Add(quicTestdata(f, "rfc9001.hex")[0], false)
	f.Add(quicTestdata(f, "rfc9369.hex")[0], false)
	f.Add(quicTestdata(f, "chrome.hex")[0], false)
	f.Add(quicLongHeader(quicV1, 1, quicMinInitialDatagram), false)
	f.Add([]byte{}, false)

	hello := quicClientHello("example.org")
	f.Add(unhex(f, rfcCryptoFrame), true)
	f.Add(quicCrypto(0, hello), true)
	f.Add(testutil.Join(quicCrypto(60, hello[60:]), []byte{quicFrameTypePing}, quicCrypto(0, hello[:70])), true)
	f.Add(testutil.Join(quicCrypto(0, hello), quicCrypto(0, quicClientHello("example.com"))), true)
	f.Add(testutil.Join([]byte{quicFrameTypeAck, 9}, quicVarint(1000), []byte{2, 1, 0, 1, 2, 0}, quicCrypto(0, hello)), true)
	f.Add(testutil.Join(quicCrypto(0, hello), []byte{quicFrameTypeConnectionClose, 0x0a, 0x06, 3, 'b', 'y', 'e'}), true)
	f.Add([]byte{}, true)

	f.Fuzz(func(t *testing.T, data []byte, frames bool) {
		if !frames {
			fuzzQUICHost(t, data)
			return
		}
		// more does not fit in a datagram
		if len(data) > 60000 {
			data = data[:60000]
		}
		host, err := fuzzQUICHost(t, quicInitial(quicSpec{payload: data}))
		if errors.Is(err, ErrNotQUIC) {
			t.Errorf("the packet was not opened: %v", err)
		}

		// The frames mean the same in every version and behind every header.
		host2, err2 := fuzzQUICHost(t, quicInitial(quicSpec{
			version:      quicV2,
			dcid:         []byte("another connection"),
			scid:         []byte("source"),
			token:        []byte("token"),
			packetNumber: 0x01020304,
			pnLength:     4,
			payload:      data,
		}))
		if host2 != host || (err2 == nil) != (err == nil) {
			t.Errorf("version 1: %q, %v; version 2: %q, %v", host, err, host2, err2)
		}
	})
}

func fuzzQUICHost(t *testing.T, datagram []byte) (string, error) {
	host, err := quicHost(t, datagram)
	switch {
	case err != nil && host != "":
		t.Errorf("got both host %q and error %v", host, err)
	case err == nil && host == "":
		t.Errorf("got neither a host nor an error")
	}
	testutil.CheckFuzzHostChars(t, host)

	// A datagram that comes twice tells nothing new.
	host2, err2 := quicHost(t, datagram, datagram)
	if host2 != host || (err2 == nil) != (err == nil) {
		t.Errorf("once: %q, %v; twice: %q, %v", host, err, host2, err2)
	}
	return host, err
}
