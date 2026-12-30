package transport

import (
	"slices"
	"testing"
)

// The preset's first_stream_id has to set the ID of the first request on the
// connection, with later requests counting up from it in steps of two. okhttp
// opens on 3 (Http2Connection.kt); a preset that does not set it opens on 1.
func TestFirstStreamIDReachesTheWire(t *testing.T) {
	tests := []struct {
		name  string
		http2 string
		want  []uint32
	}{
		{name: "first-stream-3", http2: `,"http2":{"first_stream_id":3}`, want: []uint32{3, 5}},
		{name: "first-stream-unset", http2: "", want: []uint32{1, 3}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			registerPreset(t, tt.name, tt.http2)
			s := startH2Server(t, h2Config{})
			tr := pingTransport(t, tt.name)

			getOnce(t, tr, s.url("/one"))
			getOnce(t, tr, s.url("/two"))

			var got []uint32
			for _, f := range s.only(frHeaders) {
				got = append(got, f.StreamID)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("HEADERS on streams %v, want %v\n%s", got, tt.want, s.dump())
			}
			if n := s.connCount(); n != 1 {
				t.Errorf("requests used %d connections, want 1", n)
			}
		})
	}
}
