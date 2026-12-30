package fingerprint

import (
	"fmt"
	"strings"
	"testing"
)

// buildFirstStreamPreset loads a preset based on base with the given http2 block.
func buildFirstStreamPreset(t *testing.T, name, base, http2 string) *Preset {
	t.Helper()
	p, err := LoadAndBuildPresetFromJSON(fmt.Appendf(nil,
		`{"version":1,"preset":{"name":%q,"based_on":%q,"http2":%s}}`, name, base, http2))
	if err != nil {
		t.Fatalf("load %s: %v", name, err)
	}
	return p
}

func TestFirstStreamIDFromJSON(t *testing.T) {
	const parentName = "first-stream-parent"
	parent := buildFirstStreamPreset(t, parentName, "chrome-latest", `{"first_stream_id":3}`)
	if err := RegisterStrict(parentName, parent); err != nil {
		t.Fatalf("register %s: %v", parentName, err)
	}
	t.Cleanup(func() { Unregister(parentName) })

	tests := []struct {
		name  string
		base  string
		http2 string
		want  uint32
	}{
		{name: "unset", base: "chrome-latest", http2: `{}`, want: 1},
		{name: "set", base: "chrome-latest", http2: `{"first_stream_id":3}`, want: 3},
		{name: "largest", base: "chrome-latest", http2: `{"first_stream_id":2147483645}`, want: 2147483645},
		{name: "inherited", base: parentName, http2: `{"max_frame_size":16384}`, want: 3},
		{name: "overridden", base: parentName, http2: `{"first_stream_id":1}`, want: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := buildFirstStreamPreset(t, "first-stream-child", tt.base, tt.http2)
			if got := p.H2FirstStreamID(); got != tt.want {
				t.Errorf("H2FirstStreamID() = %d, want %d", got, tt.want)
			}
		})
	}

	// A child's value must not write through to the preset it is based on.
	if got := parent.H2FirstStreamID(); got != 3 {
		t.Errorf("parent H2FirstStreamID() = %d after building children, want 3", got)
	}
}

// With no base there is no H2Config to inherit, so the field alone has to
// allocate one.
func TestFirstStreamIDAllocatesH2Config(t *testing.T) {
	p := &Preset{}
	if got := p.H2FirstStreamID(); got != 1 {
		t.Errorf("H2FirstStreamID() with no H2Config = %d, want 1", got)
	}
	if err := applyHTTP2(p, &HTTP2Spec{FirstStreamID: new(uint32(3))}); err != nil {
		t.Fatalf("applyHTTP2: %v", err)
	}
	if got := p.H2FirstStreamID(); got != 3 {
		t.Errorf("H2FirstStreamID() = %d, want 3", got)
	}
}

func TestClonePresetDeepCopiesFirstStreamID(t *testing.T) {
	src := &Preset{H2Config: &H2FingerprintConfig{FirstStreamID: new(uint32(3))}}
	*clonePreset(src).H2Config.FirstStreamID = 5
	if got := src.H2FirstStreamID(); got != 3 {
		t.Errorf("source H2FirstStreamID() = %d after changing the clone, want 3", got)
	}
}

func TestFirstStreamIDDescribe(t *testing.T) {
	const name = "first-stream-describe"
	p := buildFirstStreamPreset(t, name, "chrome-latest", `{"first_stream_id":3}`)
	if err := RegisterStrict(name, p); err != nil {
		t.Fatalf("register %s: %v", name, err)
	}
	t.Cleanup(func() { Unregister(name) })

	desc, err := Describe(name)
	if err != nil {
		t.Fatalf("Describe(%s): %v", name, err)
	}
	if !strings.Contains(desc, `"first_stream_id": 3`) {
		t.Errorf("Describe(%s) does not carry first_stream_id 3", name)
	}
	back, err := LoadAndBuildPresetFromJSON([]byte(strings.ReplaceAll(desc, name, name+"-back")))
	if err != nil {
		t.Fatalf("load the description of %s: %v", name, err)
	}
	if got := back.H2FirstStreamID(); got != 3 {
		t.Errorf("H2FirstStreamID() after a describe round trip = %d, want 3", got)
	}

	for _, builtin := range []string{"chrome-latest", "firefox-latest", "safari-latest"} {
		desc, err := Describe(builtin)
		if err != nil {
			t.Fatalf("Describe(%s): %v", builtin, err)
		}
		if strings.Contains(desc, "first_stream_id") {
			t.Errorf("Describe(%s) carries first_stream_id, want it omitted when unset", builtin)
		}
	}
}

func TestFirstStreamIDRefusesInvalid(t *testing.T) {
	for _, id := range []uint32{0, 2, 2147483647, 2147483649} {
		_, err := LoadAndBuildPresetFromJSON(fmt.Appendf(nil,
			`{"version":1,"preset":{"name":"first-stream-bad","based_on":"chrome-latest","http2":{"first_stream_id":%d}}}`, id))
		if err == nil {
			t.Errorf("first_stream_id %d loaded, want an error", id)
			continue
		}
		if want := fmt.Sprintf("first_stream_id: %d ", id); !strings.Contains(err.Error(), want) {
			t.Errorf("first_stream_id %d: error %q does not name the field and value", id, err)
		}
	}
}
