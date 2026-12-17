package custodian

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The Go client and the custodian together: the custodian serves, its own commands fill a slot with a certificate a
// Go authority signs, and a TLS 1.3 handshake is made whose client's only key is the custodian's. Run where
// CUSTODIAN_BIN names the binary.
func TestATLSClientWhoseOnlyKeyIsTheCustodians(t *testing.T) {
	bin := os.Getenv("CUSTODIAN_BIN")
	if bin == "" {
		t.Skip("CUSTODIAN_BIN names no custodian")
	}
	dir, err := os.MkdirTemp(shortTemp(), "cu")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "custodian.sock")
	uid := os.Getuid()
	config := fmt.Sprintf("socket = %q\ninstallers = [%d]\n\n[[slot]]\nname = \"kubelet-client\"\nalgorithm = \"p384\"\nsigners = [%d]\ninstallers = [%d]\n", socket, uid, uid, uid)
	configPath := filepath.Join(dir, "custodian.toml")
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	server := exec.Command(bin, "serve", "--config", configPath)
	server.Stderr = os.Stderr
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Process.Kill(); _ = server.Wait() }()
	for i := 0; i < 200; i++ {
		if _, err := os.Stat(socket); err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	run := func(stdin string, args ...string) string {
		t.Helper()
		command := exec.Command(bin, append([]string{"--socket", socket}, args...)...)
		command.Stdin = strings.NewReader(stdin)
		out, err := command.Output()
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return string(out)
	}

	caKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "kubernetes"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	run(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})), "anchors")
	request := run("", "request", "--slot", "kubelet-client", "--common-name", "system:node:w-1", "--organization", "system:nodes")
	block, _ := pem.Decode([]byte(request))
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		t.Fatalf("the custodian's request: %v", err)
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: csr.Subject,
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, ca, csr.PublicKey, caKey)
	run(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})), "install", "--slot", "kubelet-client")

	serverKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	serverDER, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "apiserver"}, DNSNames: []string{"apiserver"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, ca, &serverKey.PublicKey, caKey)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{serverDER}, PrivateKey: serverKey}},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	seen := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			seen <- "accept: " + err.Error()
			return
		}
		defer conn.Close()
		tlsConn := conn.(*tls.Conn)
		if err := tlsConn.Handshake(); err != nil {
			seen <- "handshake: " + err.Error()
			return
		}
		seen <- tlsConn.ConnectionState().PeerCertificates[0].Subject.CommonName
	}()

	client := &Client{Socket: socket, Timeout: 5 * time.Second}
	cert, err := client.TLSCertificate("kubelet-client")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: "apiserver",
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cert, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if got := <-seen; got != "system:node:w-1" {
		t.Fatalf("the server saw %q", got)
	}
	// A refusal comes back as one.
	if _, err := client.Sign("kubelet-client", []byte("a record")); err == nil || !strings.Contains(err.Error(), "NOT_TLS13") {
		t.Fatalf("a record signed, or refused unsaid: %v", err)
	}
}

// shortTemp is a directory whose socket paths fit a Unix socket's 108 bytes, whatever TMPDIR is.
func shortTemp() string {
	if temp := os.TempDir(); len(temp) < 60 {
		return temp
	}
	return "/tmp"
}
