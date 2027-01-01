package fingerprint

import (
	"fmt"
	"strconv"
	"strings"

	tls "github.com/sardanioss/utls"
	"github.com/sardanioss/utls/dicttls"
)

// JA3Extras provides extension data that JA3 cannot capture.
// JA3 only encodes extension IDs, not the data within them.
type JA3Extras struct {
	SignatureAlgorithms           []tls.SignatureScheme
	DelegatedCredentialAlgorithms []tls.SignatureScheme // for ext 34; nil = Chrome defaults
	ALPN                          []string
	CertCompAlgs                  []tls.CertCompressionAlgo
	PermuteExtensions             bool
	RecordSizeLimit               uint16 // default: 0x4001
	KeyShareCurves                int    // number of curves to send key shares for; 0 = 1 (default)

	// ECHPayloadLens and ECHAEADs shape the GREASE encrypted_client_hello
	// extension (65037), which a browser sends when it has no ECH configuration
	// for the server. They have no effect on a JA3 that does not list 65037, or
	// on a connection that uses real ECH.

	// ECHPayloadLens are the candidate payload lengths, one drawn for each
	// connection. They leave out the 16-byte AEAD tag, like CandidatePayloadLens
	// in utls: 223 sends 239 bytes. Empty = 128, which sends 144.
	ECHPayloadLens []uint16

	// ECHAEADs are the candidate HPKE AEAD ids, one drawn for each connection:
	// 1 = AES-128-GCM, 2 = AES-256-GCM, 3 = ChaCha20-Poly1305. The KDF is always
	// HKDF-SHA256. Empty = AES-128-GCM.
	ECHAEADs []uint16
}

// maxECHPayloadLen is the longest ECHPayloadLens entry accepted: what one TLS
// record holds, far above what a browser sends. All extensions of a ClientHello
// share one uint16 length, which utls does not check, so this has to leave room
// for the others.
const maxECHPayloadLen = 1 << 14

// checkECH reports the first ECH value that cannot be sent. utls panics on an
// unknown AEAD id, and writes a wrong length when a payload does not fit in the
// ClientHello.
func (e *JA3Extras) checkECH() error {
	for _, n := range e.ECHPayloadLens {
		if n == 0 || n > maxECHPayloadLen {
			return fmt.Errorf("ech_payload_lens: %d is out of range (1-%d)", n, maxECHPayloadLen)
		}
	}
	for _, id := range e.ECHAEADs {
		switch id {
		case dicttls.AEAD_AES_128_GCM, dicttls.AEAD_AES_256_GCM, dicttls.AEAD_CHACHA20_POLY1305:
		default:
			return fmt.Errorf("ech_aeads: unknown AEAD id %d (valid: 1 = AES-128-GCM, "+
				"2 = AES-256-GCM, 3 = ChaCha20-Poly1305)", id)
		}
	}
	return nil
}

// defaultJA3Extras returns sensible defaults matching modern Chrome.
func defaultJA3Extras() *JA3Extras {
	return &JA3Extras{
		SignatureAlgorithms: []tls.SignatureScheme{
			tls.ECDSAWithP256AndSHA256,
			tls.PSSWithSHA256,
			tls.PKCS1WithSHA256,
			tls.ECDSAWithP384AndSHA384,
			tls.PSSWithSHA384,
			tls.PKCS1WithSHA384,
			tls.PSSWithSHA512,
			tls.PKCS1WithSHA512,
		},
		ALPN:            []string{"h2", "http/1.1"},
		CertCompAlgs:    []tls.CertCompressionAlgo{tls.CertCompressionBrotli},
		RecordSizeLimit: 0x4001,
	}
}

// isGREASE returns true if the value is a TLS GREASE value (RFC 8701).
func isGREASE(v uint16) bool {
	return (v & 0x0f0f) == 0x0a0a
}

// ParseJA3 parses a JA3 fingerprint string into a *tls.ClientHelloSpec.
// Format: TLSVersion,CipherSuites,Extensions,EllipticCurves,PointFormats
// Fields use dash-separated decimal values.
// If extras is nil, sensible defaults (matching modern Chrome) are used.
// Extras with an ECH value that cannot be sent are an error, also when the JA3
// does not list extension 65037.
func ParseJA3(ja3 string, extras *JA3Extras) (*tls.ClientHelloSpec, error) {
	if extras == nil {
		extras = defaultJA3Extras()
	} else {
		// Make a shallow copy to avoid mutating the caller's struct, then
		// apply defaults for any fields not explicitly set. This handles
		// the case where extras is partially filled (e.g., only
		// PermuteExtensions set) — nil fields would produce empty TLS
		// extensions that cause handshake failures.
		merged := *extras
		extras = &merged
		defaults := defaultJA3Extras()
		if len(extras.SignatureAlgorithms) == 0 {
			extras.SignatureAlgorithms = defaults.SignatureAlgorithms
		}
		if len(extras.ALPN) == 0 {
			extras.ALPN = defaults.ALPN
		}
		if len(extras.CertCompAlgs) == 0 {
			extras.CertCompAlgs = defaults.CertCompAlgs
		}
		if extras.RecordSizeLimit == 0 {
			extras.RecordSizeLimit = defaults.RecordSizeLimit
		}
		if err := extras.checkECH(); err != nil {
			return nil, fmt.Errorf("ja3: %w", err)
		}
	}

	parts := strings.Split(ja3, ",")
	if len(parts) != 5 {
		return nil, fmt.Errorf("ja3: expected 5 comma-separated fields, got %d", len(parts))
	}

	// Parse TLS version
	tlsVersion, err := strconv.ParseUint(strings.TrimSpace(parts[0]), 10, 16)
	if err != nil {
		return nil, fmt.Errorf("ja3: invalid TLS version %q: %w", parts[0], err)
	}

	// Parse cipher suites
	cipherSuites, err := parseDashSeparatedUint16(parts[1])
	if err != nil {
		return nil, fmt.Errorf("ja3: invalid cipher suites: %w", err)
	}
	// Filter GREASE from cipher suites
	var filteredCiphers []uint16
	for _, cs := range cipherSuites {
		if !isGREASE(cs) {
			filteredCiphers = append(filteredCiphers, cs)
		}
	}

	// Parse extension IDs
	extensionIDs, err := parseDashSeparatedUint16(parts[2])
	if err != nil {
		return nil, fmt.Errorf("ja3: invalid extensions: %w", err)
	}

	// Parse elliptic curves (supported groups)
	curves, err := parseDashSeparatedUint16(parts[3])
	if err != nil {
		return nil, fmt.Errorf("ja3: invalid elliptic curves: %w", err)
	}
	var filteredCurves []tls.CurveID
	for _, c := range curves {
		if !isGREASE(c) {
			filteredCurves = append(filteredCurves, tls.CurveID(c))
		}
	}

	// Parse point formats
	pointFormats, err := parseDashSeparatedUint8(parts[4])
	if err != nil {
		return nil, fmt.Errorf("ja3: invalid point formats: %w", err)
	}

	// Build extensions list
	extensions, err := buildExtensions(extensionIDs, extras, filteredCurves, pointFormats)
	if err != nil {
		return nil, fmt.Errorf("ja3: %w", err)
	}

	// Determine TLS version range.
	// JA3 records the ClientHello version field which is always 0x0303 (TLS 1.2)
	// even for TLS 1.3 clients (actual version is in supported_versions extension).
	// If supported_versions (ext 43) is present, set max to TLS 1.3.
	// MinVersion is TLS 1.2 — modern servers reject TLS 1.0/1.1, and ApplyPreset
	// can override the utls.Config MinVersion with the spec's value.
	minVersion := uint16(tls.VersionTLS12)
	maxVersion := uint16(tlsVersion)
	for _, id := range extensionIDs {
		if id == 43 { // supported_versions
			maxVersion = tls.VersionTLS13
			break
		}
	}
	if maxVersion < tls.VersionTLS10 {
		maxVersion = tls.VersionTLS12
	}

	// Shuffle extensions if requested (Chrome 106+ shuffles to avoid ossification)
	if extras.PermuteExtensions {
		extensions = tls.ShuffleChromeTLSExtensions(extensions)
	}

	spec := &tls.ClientHelloSpec{
		TLSVersMin:         minVersion,
		TLSVersMax:         maxVersion,
		CipherSuites:       filteredCiphers,
		CompressionMethods: []uint8{0}, // null compression
		Extensions:         extensions,
	}

	return spec, nil
}

// buildExtensions converts extension IDs to tls.TLSExtension objects.
func buildExtensions(ids []uint16, extras *JA3Extras, curves []tls.CurveID, pointFormats []uint8) ([]tls.TLSExtension, error) {
	var extensions []tls.TLSExtension

	for _, id := range ids {
		if isGREASE(id) {
			extensions = append(extensions, &tls.UtlsGREASEExtension{})
			continue
		}

		ext := extensionForID(id, extras, curves, pointFormats)
		extensions = append(extensions, ext)
	}

	return extensions, nil
}

// extensionForID returns the appropriate TLSExtension for a given extension ID.
func extensionForID(id uint16, extras *JA3Extras, curves []tls.CurveID, pointFormats []uint8) tls.TLSExtension {
	switch id {
	case 0: // server_name (SNI)
		return &tls.SNIExtension{}

	case 5: // status_request (OCSP stapling)
		return &tls.StatusRequestExtension{}

	case 10: // supported_groups (elliptic curves)
		return &tls.SupportedCurvesExtension{Curves: curves}

	case 11: // ec_point_formats
		return &tls.SupportedPointsExtension{SupportedPoints: pointFormats}

	case 13: // signature_algorithms
		return &tls.SignatureAlgorithmsExtension{
			SupportedSignatureAlgorithms: extras.SignatureAlgorithms,
		}

	case 16: // ALPN
		return &tls.ALPNExtension{AlpnProtocols: extras.ALPN}

	case 17: // status_request_v2
		return &tls.StatusRequestV2Extension{}

	case 18: // signed_certificate_timestamp (SCT)
		return &tls.SCTExtension{}

	case 21: // padding
		return &tls.UtlsPaddingExtension{GetPaddingLen: tls.BoringPaddingStyle}

	case 22: // encrypt_then_mac — utls has no dedicated type; use GenericExtension
		return &tls.GenericExtension{Id: 22}

	case 23: // extended_master_secret
		return &tls.UtlsExtendedMasterSecretExtension{}

	case 27: // compress_certificate
		return &tls.UtlsCompressCertExtension{
			Algorithms: extras.CertCompAlgs,
		}

	case 28: // record_size_limit
		limit := extras.RecordSizeLimit
		if limit == 0 {
			limit = 0x4001
		}
		return &tls.FakeRecordSizeLimitExtension{Limit: limit}

	case 34: // delegated_credentials
		dcAlgs := extras.DelegatedCredentialAlgorithms
		if dcAlgs == nil {
			// Chrome default
			dcAlgs = []tls.SignatureScheme{
				tls.ECDSAWithP256AndSHA256,
				tls.ECDSAWithP384AndSHA384,
				tls.ECDSAWithP521AndSHA512,
				tls.ECDSAWithSHA1,
			}
		}
		return &tls.DelegatedCredentialsExtension{
			SupportedSignatureAlgorithms: dcAlgs,
		}

	case 35: // session_ticket
		return &tls.SessionTicketExtension{}

	case 41: // pre_shared_key (PSK) — placeholder, actual data set during handshake
		return &tls.UtlsPreSharedKeyExtension{}

	case 43: // supported_versions
		return &tls.SupportedVersionsExtension{
			Versions: []uint16{
				tls.VersionTLS13,
				tls.VersionTLS12,
			},
		}

	case 44: // cookie
		return &tls.CookieExtension{}

	case 45: // psk_key_exchange_modes
		return &tls.PSKKeyExchangeModesExtension{
			Modes: []uint8{tls.PskModeDHE},
		}

	case 49: // post_handshake_auth
		return &tls.GenericExtension{Id: 49}

	case 50: // signature_algorithms_cert
		// Chrome sends a broader list for cert verification than for handshake
		// signatures (ext 13). This includes legacy algorithms needed to verify
		// certificate chains signed with older algorithms.
		return &tls.SignatureAlgorithmsCertExtension{
			SupportedSignatureAlgorithms: []tls.SignatureScheme{
				tls.ECDSAWithP256AndSHA256,
				tls.PSSWithSHA256,
				tls.PKCS1WithSHA256,
				tls.ECDSAWithP384AndSHA384,
				tls.PSSWithSHA384,
				tls.PKCS1WithSHA384,
				tls.PSSWithSHA512,
				tls.PKCS1WithSHA512,
				tls.PKCS1WithSHA1,
			},
		}

	case 51: // key_share
		// By default, send key share for the first non-GREASE curve only.
		// Firefox 148 sends key shares for 3 curves (X25519MLKEM768, X25519, P-256).
		// Use extras.KeyShareCurves to control how many key shares are sent.
		maxShares := 1
		if extras.KeyShareCurves > 0 {
			maxShares = extras.KeyShareCurves
		}
		// Hybrid post-quantum curves (X25519MLKEM768, X25519Kyber768Draft00)
		// must be paired with a classical X25519 key share — every real Chrome
		// and Firefox does this, and utls' TLS 1.3 handshake consistency check
		// requires keyShareKeys.ecdhe to be non-nil even when the spec only
		// has an MLKEM share, so a single MLKEM share trips
		// `local error: tls: internal error` before any wire traffic.
		// Auto-bump to 2 shares when the first non-GREASE curve is hybrid PQ.
		if maxShares < 2 {
			for _, curve := range curves {
				if isGREASE(uint16(curve)) {
					continue
				}
				if uint16(curve) == 0x11EC || uint16(curve) == 0x6399 {
					// 0x11EC = X25519MLKEM768 (4588), 0x6399 = X25519Kyber768Draft00 (25497)
					maxShares = 2
				}
				break
			}
		}
		var keyShares []tls.KeyShare
		for _, curve := range curves {
			if !isGREASE(uint16(curve)) {
				keyShares = append(keyShares, tls.KeyShare{Group: curve})
				if len(keyShares) >= maxShares {
					break
				}
			}
		}
		return &tls.KeyShareExtension{KeyShares: keyShares}

	case 57: // quic_transport_parameters — skip for TCP TLS
		return &tls.GenericExtension{Id: 57}

	case 17513: // application_settings (ALPS)
		return &tls.ApplicationSettingsExtension{
			SupportedProtocols: extras.ALPN,
		}

	case 65037: // encrypted_client_hello (ECH)
		// GREASEEncryptedClientHelloExtension auto-generates cipher suite and
		// payload length when fields are left zero/nil.
		var suites []tls.HPKESymmetricCipherSuite
		for _, aead := range extras.ECHAEADs {
			suites = append(suites, tls.HPKESymmetricCipherSuite{
				KdfId:  dicttls.HKDF_SHA256,
				AeadId: aead,
			})
		}
		return &tls.GREASEEncryptedClientHelloExtension{
			CandidateCipherSuites: suites,
			CandidatePayloadLens:  extras.ECHPayloadLens,
		}

	case 65281: // renegotiation_info
		return &tls.RenegotiationInfoExtension{Renegotiation: tls.RenegotiateOnceAsClient}

	default:
		// Unknown extension — use GenericExtension with empty data
		return &tls.GenericExtension{Id: id}
	}
}

// parseDashSeparatedUint16 parses a dash-separated string of decimal uint16 values.
func parseDashSeparatedUint16(s string) ([]uint16, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	parts := strings.Split(s, "-")
	result := make([]uint16, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		v, err := strconv.ParseUint(p, 10, 16)
		if err != nil {
			return nil, fmt.Errorf("invalid value %q: %w", p, err)
		}
		result = append(result, uint16(v))
	}
	return result, nil
}

// parseDashSeparatedUint8 parses a dash-separated string of decimal uint8 values.
func parseDashSeparatedUint8(s string) ([]uint8, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	parts := strings.Split(s, "-")
	result := make([]uint8, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		v, err := strconv.ParseUint(p, 10, 8)
		if err != nil {
			return nil, fmt.Errorf("invalid value %q: %w", p, err)
		}
		result = append(result, uint8(v))
	}
	return result, nil
}

// JA3HasExtension checks if a JA3 string contains a specific TLS extension ID.
// The extensions field is the third comma-separated part, with dash-separated IDs.
func JA3HasExtension(ja3, extID string) bool {
	parts := strings.Split(ja3, ",")
	if len(parts) < 3 {
		return false
	}
	for _, id := range strings.Split(parts[2], "-") {
		if strings.TrimSpace(id) == extID {
			return true
		}
	}
	return false
}
