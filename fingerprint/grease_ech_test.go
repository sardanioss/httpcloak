package fingerprint

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	utls "github.com/sardanioss/utls"
)

// A JA3 lists extension 65037 (encrypted_client_hello) but not what is in it,
// so firefox-148 used to send the library's defaults: always 144 bytes and
// always AES-128-GCM. Firefox 148 sends 239 bytes and one of two AEADs.

// echJA3 is a short JA3 that lists extension 65037.
const echJA3 = "771,4865-4866-4867,0-10-11-13-16-43-45-51-65037,29-23-24,0"

// greaseECH is the part of the extension that tells browsers apart.
type greaseECH struct {
	kdf, aead  uint16
	payloadLen int // as sent, with the AEAD tag
}

// sentGREASEECH builds a complete ClientHello from spec and returns what its
// encrypted_client_hello extension holds, or false when it has none.
func sentGREASEECH(t *testing.T, spec *utls.ClientHelloSpec) (greaseECH, bool) {
	t.Helper()
	conn := utls.UClient(nil, &utls.Config{ServerName: "example.com", OmitEmptyPsk: true}, utls.HelloCustom)
	if err := conn.ApplyPreset(spec); err != nil {
		t.Fatalf("ApplyPreset: %v", err)
	}
	if err := conn.BuildHandshakeState(); err != nil {
		t.Fatalf("BuildHandshakeState: %v", err)
	}
	// Parsing it checks the length fields around the extensions.
	if utls.UnmarshalClientHello(conn.HandshakeState.Hello.Raw) == nil {
		t.Fatalf("the ClientHello does not parse: %x", conn.HandshakeState.Hello.Raw)
	}
	i := slices.IndexFunc(conn.Extensions, func(e utls.TLSExtension) bool {
		_, ok := e.(*utls.GREASEEncryptedClientHelloExtension)
		return ok
	})
	if i < 0 {
		return greaseECH{}, false
	}
	b := make([]byte, conn.Extensions[i].Len())
	if _, err := conn.Extensions[i].Read(b); err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("read the extension: %v", err)
	}
	if !bytes.Contains(conn.HandshakeState.Hello.Raw, b) {
		t.Fatalf("the ClientHello does not contain the extension %x", b)
	}
	// Id, length and type take 5 bytes, then KDF, AEAD, a config id byte, and
	// the key and the payload behind a length each.
	if n := int(binary.BigEndian.Uint16(b[2:])); n != len(b)-4 {
		t.Fatalf("extension length field is %d, want %d", n, len(b)-4)
	}
	payload := b[12+int(binary.BigEndian.Uint16(b[10:])):]
	if n := int(binary.BigEndian.Uint16(payload)); n != len(payload)-2 {
		t.Fatalf("payload length field is %d, want %d", n, len(payload)-2)
	}
	return greaseECH{
		kdf:        binary.BigEndian.Uint16(b[5:]),
		aead:       binary.BigEndian.Uint16(b[7:]),
		payloadLen: len(payload) - 2,
	}, true
}

// echDraws is how many hellos a test builds to see every candidate. With three
// of them, the most a test here has, it misses one in fewer than one run in
// 10^10.
const echDraws = 64

// checkGREASEECH builds many hellos and checks that the payload lengths and the
// AEADs are exactly the wanted ones, each seen at least once.
func checkGREASEECH(t *testing.T, build func() (*utls.ClientHelloSpec, error), wantLens []int, wantAEADs []uint16) {
	t.Helper()
	lens, aeads := map[int]int{}, map[uint16]int{}
	for range echDraws {
		spec, err := build()
		if err != nil {
			t.Fatal(err)
		}
		ech, ok := sentGREASEECH(t, spec)
		if !ok {
			t.Fatal("the ClientHello has no GREASE encrypted_client_hello extension")
		}
		if ech.kdf != 1 {
			t.Errorf("KDF = %d, want 1 (HKDF-SHA256)", ech.kdf)
		}
		lens[ech.payloadLen]++
		aeads[ech.aead]++
	}
	for n := range lens {
		if !slices.Contains(wantLens, n) {
			t.Errorf("payload of %d bytes sent, want only %v", n, wantLens)
		}
	}
	for _, n := range wantLens {
		if lens[n] == 0 {
			t.Errorf("no payload of %d bytes in %d hellos", n, echDraws)
		}
	}
	for id := range aeads {
		if !slices.Contains(wantAEADs, id) {
			t.Errorf("AEAD %d sent, want only %v", id, wantAEADs)
		}
	}
	for _, id := range wantAEADs {
		if aeads[id] == 0 {
			t.Errorf("AEAD %d not sent in %d hellos", id, echDraws)
		}
	}
}

// presetSpec is how the HTTP/1.1 and HTTP/2 transports ask for a preset's hello.
func presetSpec(p *Preset) func() (*utls.ClientHelloSpec, error) {
	return func() (*utls.ClientHelloSpec, error) {
		spec, _, err := ResolveClientHelloSpec(p, "", nil, false, 1)
		return spec, err
	}
}

func TestFirefoxPresetsGREASEECH(t *testing.T) {
	for name, build := range presets {
		if !strings.HasPrefix(name, "firefox-") {
			continue
		}
		t.Run(name, func(t *testing.T) {
			checkGREASEECH(t, presetSpec(build()), []int{239}, []uint16{1, 3})
		})
	}
}

// Chrome draws the length from four values and picks the AEAD by hardware, which
// is always AES-128-GCM here.
func TestChromePresetsGREASEECH(t *testing.T) {
	chromeLens := []int{144, 176, 208, 240}
	seen := 0
	for name, build := range presets {
		if !strings.Contains(name, "chrome") {
			continue
		}
		p := build()
		if p.ClientHelloID.Client != "Chrome" {
			continue // Chrome on iOS uses Apple's TLS stack
		}
		seen++
		t.Run(name, func(t *testing.T) {
			lens := map[int]bool{}
			for range 24 {
				spec, err := presetSpec(p)()
				if err != nil {
					t.Fatal(err)
				}
				ech, ok := sentGREASEECH(t, spec)
				if !ok {
					t.Fatal("the ClientHello has no GREASE encrypted_client_hello extension")
				}
				if ech.kdf != 1 || ech.aead != 1 || !slices.Contains(chromeLens, ech.payloadLen) {
					t.Errorf("sent %+v, want KDF 1, AEAD 1 and a payload of one of %v bytes", ech, chromeLens)
				}
				lens[ech.payloadLen] = true
			}
			if len(lens) < 2 {
				t.Errorf("all 24 hellos have a payload of the same length, %v", lens)
			}
		})
	}
	if seen == 0 {
		t.Error("no Chrome preset found")
	}
}

func TestParseJA3GREASEECH(t *testing.T) {
	for _, tc := range []struct {
		name      string
		extras    *JA3Extras
		wantLens  []int
		wantAEADs []uint16
	}{
		// What a JA3 sent before these fields existed.
		{"nil extras", nil, []int{144}, []uint16{1}},
		{"empty extras", &JA3Extras{}, []int{144}, []uint16{1}},
		{"empty slices", &JA3Extras{ECHPayloadLens: []uint16{}, ECHAEADs: []uint16{}}, []int{144}, []uint16{1}},

		{"lengths only", &JA3Extras{ECHPayloadLens: []uint16{128, 223}}, []int{144, 239}, []uint16{1}},
		{"AEADs only", &JA3Extras{ECHAEADs: []uint16{1, 2, 3}}, []int{144}, []uint16{1, 2, 3}},
		{"both", &JA3Extras{ECHPayloadLens: []uint16{224}, ECHAEADs: []uint16{3}}, []int{240}, []uint16{3}},
		{"shortest", &JA3Extras{ECHPayloadLens: []uint16{1}}, []int{17}, []uint16{1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkGREASEECH(t, func() (*utls.ClientHelloSpec, error) {
				return ParseJA3(echJA3, tc.extras)
			}, tc.wantLens, tc.wantAEADs)
		})
	}
}

// The longest length that is accepted leaves room for the other extensions of a
// browser's hello.
func TestLongestECHPayloadFitsTheHello(t *testing.T) {
	p := Firefox148()
	p.JA3Extras.ECHPayloadLens = []uint16{maxECHPayloadLen}
	checkGREASEECH(t, presetSpec(p), []int{16384 + 16}, []uint16{1, 3})
}

// Values that cannot be sent are an error from ParseJA3, never a panic in the
// handshake, and the same error when a preset loads.
func TestInvalidECHValuesAreRefused(t *testing.T) {
	for _, tc := range []struct {
		name string
		json string // inside ja3_extras, or at the top of the tls block
		want string
	}{
		{"zero length", `"ech_payload_lens": [0]`, "ech_payload_lens: 0 is out of range (1-16384)"},
		{"length too long", `"ech_payload_lens": [223, 16385]`, "ech_payload_lens: 16385 is out of range (1-16384)"},
		{"AEAD 0", `"ech_aeads": [0]`, "ech_aeads: unknown AEAD id 0"},
		{"AEAD 4", `"ech_aeads": [1, 4]`, "ech_aeads: unknown AEAD id 4"},
		{"export-only AEAD", `"ech_aeads": [65535]`, "ech_aeads: unknown AEAD id 65535"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var spec JA3ExtrasSpec
			if err := json.Unmarshal([]byte("{"+tc.json+"}"), &spec); err != nil {
				t.Fatal(err)
			}
			extras := &JA3Extras{ECHPayloadLens: spec.ECHPayloadLens, ECHAEADs: spec.ECHAEADs}
			for _, ja3 := range []string{echJA3, "771,4865,0-10-11,29,0"} {
				if _, err := ParseJA3(ja3, extras); err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("ParseJA3(%q) error = %v, want one with %q", ja3, err, tc.want)
				}
			}
			for form, tls := range map[string]string{
				"ja3_extras": `"ja3": "` + echJA3 + `", "ja3_extras": {` + tc.json + `}`,
				"top level":  `"ja3": "` + echJA3 + `", ` + tc.json,
			} {
				if _, err := loadECHPreset(t, "firefox-148", tls); err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("%s: load error = %v, want one with %q", form, err, tc.want)
				}
			}
		})
	}
}

// loadECHPreset loads a preset with the given parent and tls block.
func loadECHPreset(t *testing.T, basedOn, tls string) (*Preset, error) {
	t.Helper()
	return LoadAndBuildPresetFromJSON([]byte(
		`{"version":1,"preset":{"name":"grease-ech-test","based_on":"` + basedOn + `","tls":{` + tls + `}}}`))
}

func TestPresetJSONGREASEECH(t *testing.T) {
	const (
		ja3 = `"ja3": "` + echJA3 + `"`
		ech = `"ech_payload_lens": [200, 224], "ech_aeads": [2, 3]`
	)
	for _, tc := range []struct {
		name, basedOn, tls string
		wantLens           []int
		wantAEADs          []uint16
	}{
		{"ja3_extras", "chrome-146-windows", ja3 + `, "ja3_extras": {` + ech + `}`, []int{216, 240}, []uint16{2, 3}},
		{"top level", "chrome-146-windows", ja3 + `, ` + ech, []int{216, 240}, []uint16{2, 3}},
		{"top level, lengths only", "chrome-146-windows", ja3 + `, "ech_payload_lens": [224]`, []int{240}, []uint16{1}},
		{"top level, AEADs only", "chrome-146-windows", ja3 + `, "ech_aeads": [3]`, []int{144}, []uint16{3}},

		// A child that declares a ja3 and no extras has always inherited its
		// parent's, so a child of firefox-148 gets Firefox's extension.
		{"child of firefox-148 with a ja3", "firefox-148", ja3, []int{239}, []uint16{1, 3}},

		// Extras of its own replace all of the parent's, these two included.
		{"child of firefox-148 with a ja3 and ja3_extras", "firefox-148", ja3 + `, "ja3_extras": {"alpn": ["h2"]}`, []int{144}, []uint16{1}},
		{"child of firefox-148 with a ja3 and a top-level extra", "firefox-148", ja3 + `, "key_share_curves": 2`, []int{144}, []uint16{1}},

		// A parent without JA3 extras has none to pass on.
		{"child of a Chrome preset with a ja3", "chrome-146-windows", ja3, []int{144}, []uint16{1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := loadECHPreset(t, tc.basedOn, tc.tls)
			if err != nil {
				t.Fatal(err)
			}
			checkGREASEECH(t, presetSpec(p), tc.wantLens, tc.wantAEADs)
		})
	}
}

// A resuming connection is built from psk_ja3, with the extras of ja3.
func TestPSKJA3GREASEECH(t *testing.T) {
	const pskJA3 = "771,4865-4866-4867,0-10-11-13-16-43-45-51-65037-41,29-23-24,0"
	p, err := loadECHPreset(t, "firefox-148", `"ja3": "`+echJA3+`", "psk_ja3": "`+pskJA3+`"`)
	if err != nil {
		t.Fatal(err)
	}
	checkGREASEECH(t, func() (*utls.ClientHelloSpec, error) {
		spec, _, err := ResolveClientHelloSpec(p, "", nil, true, 1)
		if err != nil {
			return nil, err
		}
		if _, ok := spec.Extensions[len(spec.Extensions)-1].(utls.PreSharedKeyExtension); !ok {
			t.Fatal("the hello was not built from psk_ja3: its last extension is not pre_shared_key")
		}
		return spec, nil
	}, []int{239}, []uint16{1, 3})
}

// A JA3 the caller sets on a session brings its own extras and takes none from
// the preset, so on firefox-148 it still sends the defaults.
func TestCallerJA3DoesNotTakeThePresetsGREASEECH(t *testing.T) {
	for name, extras := range map[string]*JA3Extras{"nil extras": nil, "own extras": {KeyShareCurves: 1}} {
		t.Run(name, func(t *testing.T) {
			checkGREASEECH(t, func() (*utls.ClientHelloSpec, error) {
				spec, _, err := ResolveClientHelloSpec(Firefox148(), echJA3, extras, false, 1)
				return spec, err
			}, []int{144}, []uint16{1})
		})
	}
}

// A child must not share the slices of the preset it was cloned from.
func TestClonedPresetOwnsItsECHSlices(t *testing.T) {
	parent := Firefox148()
	child := clonePreset(parent)
	child.JA3Extras.ECHPayloadLens[0] = 1
	child.JA3Extras.ECHAEADs[0] = 2
	if got := parent.JA3Extras.ECHPayloadLens; !slices.Equal(got, []uint16{223}) {
		t.Errorf("parent's ECHPayloadLens = %v after a change to the clone, want [223]", got)
	}
	if got := parent.JA3Extras.ECHAEADs; !slices.Equal(got, []uint16{1, 3}) {
		t.Errorf("parent's ECHAEADs = %v after a change to the clone, want [1 3]", got)
	}
}

func TestExampleFirefox148GREASEECH(t *testing.T) {
	p, err := LoadAndBuildPreset(filepath.Join(findExamplesDir(), "firefox-148.json"))
	if err != nil {
		t.Fatal(err)
	}
	checkGREASEECH(t, presetSpec(p), []int{239}, []uint16{1, 3})
}
