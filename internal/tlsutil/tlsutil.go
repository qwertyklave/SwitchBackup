package tlsutil

import "crypto/tls"

// LegacyConfig returns a tls.Config that supports both modern TLS 1.2/1.3 switches
// and legacy embedded switches (e.g. HPE V1910/1920 Comware 5.20, older Cisco/ProCurve)
// that require TLS 1.0/1.1 or legacy RSA key-exchange cipher suites removed from Go's defaults.
func LegacyConfig() *tls.Config {
	var suites []uint16
	for _, cs := range tls.CipherSuites() {
		suites = append(suites, cs.ID)
	}
	for _, cs := range tls.InsecureCipherSuites() {
		suites = append(suites, cs.ID)
	}
	return &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec
		MinVersion:         tls.VersionTLS10,
		CipherSuites:       suites,
	}
}
