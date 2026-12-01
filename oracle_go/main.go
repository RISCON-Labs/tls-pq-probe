package main

// Independent External TLS 1.3 Stack Oracle (Go standard library crypto/tls).
// Shares zero code with OpenSSL; negotiates TLS 1.3 (including X25519MLKEM768 CurveID 0x11EC)
// and reports negotiated CurveID + certificate chain signature/public-key algorithms.

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sync"
	"time"
)

type OracleResult struct {
	Host            string `json:"host"`
	Reachable       bool   `json:"reachable"`
	NegotiatedCurve string `json:"negotiated_curve"`
	HybridPQ        bool   `json:"hybrid_pq"`
	LeafPubKeyAlg   string `json:"leaf_pubkey_alg"`
	LeafSigAlg      string `json:"leaf_sig_alg"`
	ChainLen        int    `json:"chain_len"`
	Error           string `json:"error,omitempty"`
}

func curveName(id tls.CurveID) (string, bool) {
	switch uint16(id) {
	case 0x11EC:
		return "X25519MLKEM768", true
	case 0x11EB:
		return "SecP256r1MLKEM768", true
	case 0x11ED:
		return "SecP384r1MLKEM1024", true
	case uint16(tls.X25519):
		return "X25519", false
	case uint16(tls.CurveP256):
		return "P-256", false
	case uint16(tls.CurveP384):
		return "P-384", false
	case uint16(tls.CurveP521):
		return "P-521", false
	default:
		return fmt.Sprintf("0x%04x", uint16(id)), false
	}
}

func probeOne(host string) OracleResult {
	dialer := &net.Dialer{Timeout: 7 * time.Second}
	cfg := &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	}
	conn, err := tls.DialWithDialer(dialer, "tcp", host+":443", cfg)
	if err != nil {
		return OracleResult{Host: host, Reachable: false, Error: err.Error()}
	}
	defer conn.Close()
	st := conn.ConnectionState()
	// Access curveID via reflection/fmt or CurveID field if exposed; Go 1.25+ exposes CurveID on ConnectionState!
	cname, isPQ := curveName(st.CurveID)
	leafPK := "UNKNOWN"
	leafSig := "UNKNOWN"
	if len(st.PeerCertificates) > 0 {
		leafPK = st.PeerCertificates[0].PublicKeyAlgorithm.String()
		leafSig = st.PeerCertificates[0].SignatureAlgorithm.String()
	}
	return OracleResult{
		Host:            host,
		Reachable:       true,
		NegotiatedCurve: cname,
		HybridPQ:        isPQ,
		LeafPubKeyAlg:   leafPK,
		LeafSigAlg:      leafSig,
		ChainLen:        len(st.PeerCertificates),
	}
}

func main() {
	hosts := os.Args[1:]
	results := make([]OracleResult, len(hosts))
	sem := make(chan struct{}, 12)
	var wg sync.WaitGroup
	for i, h := range hosts {
		wg.Add(1)
		go func(idx int, target string) {
			defer wg.Done()
			sem <- struct{}{}
			results[idx] = probeOne(target)
			<-sem
		}(i, h)
	}
	wg.Wait()
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(results)
}
