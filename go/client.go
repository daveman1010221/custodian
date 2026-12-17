// Package custodian is a client of the custodian (github.com/daveman1010221/custodian): a slot's certificate, and
// signatures by a key only the custodian holds, over its Unix socket. Its messages are generated from the same schema
// as the custodian's own (proto/custodian.proto). A key reference, `custodian:<slot>`, stands where a key file would,
// so a program that loads keys from files can be pointed at the custodian instead.
package custodian

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/daveman1010221/custodian/go/custodianpb"
	"google.golang.org/protobuf/encoding/protodelim"
)

// The custodian's socket, unless the environment names another.
const (
	DefaultSocket = "/run/custodian/custodian.sock"
	SocketEnv     = "CUSTODIAN_SOCKET"
)

// KeyPrefix marks a key the custodian holds, where a key file or key data would be: "custodian:kubelet-client".
const KeyPrefix = "custodian:"

// MaxReply is the most a reply may be, as the custodian's own limit.
const MaxReply = 1 << 20

// SlotOf is the slot a key reference names, if it is one.
func SlotOf(reference []byte) (string, bool) {
	slot, found := strings.CutPrefix(strings.TrimSpace(string(reference)), KeyPrefix)
	if !found || !plain(slot) {
		return "", false
	}
	return slot, true
}

// SlotOfFile is the slot a key file names, if it names one. Only its beginning is read: a real key file is not taken
// into memory to be looked at.
func SlotOfFile(path string) (string, bool) {
	if path == "" {
		return "", false
	}
	file, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer file.Close()
	head := make([]byte, 128)
	n, _ := io.ReadFull(file, head)
	return SlotOf(head[:n])
}

// plain is whether a slot name is the custodian's kind: lower-case letters, digits and `-`.
func plain(slot string) bool {
	if slot == "" {
		return false
	}
	for _, c := range slot {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// Client asks the custodian over its socket.
type Client struct {
	Socket  string
	Timeout time.Duration
}

// NewClient is a client of the custodian at the environment's socket, or the default.
func NewClient() *Client {
	socket := os.Getenv(SocketEnv)
	if socket == "" {
		socket = DefaultSocket
	}
	return &Client{Socket: socket, Timeout: 5 * time.Second}
}

// Refused is the custodian's refusal.
type Refused struct {
	Reason custodianpb.Refusal_Reason
	Detail string
}

func (r *Refused) Error() string {
	return fmt.Sprintf("the custodian refused (%s): %s", r.Reason, r.Detail)
}

// ask sends one request on a connection of its own, and reads its reply.
func (c *Client) ask(request *custodianpb.Request) (*custodianpb.Reply, error) {
	conn, err := net.DialTimeout("unix", c.Socket, c.Timeout)
	if err != nil {
		return nil, fmt.Errorf("the custodian at %s: %w", c.Socket, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(c.Timeout))
	if _, err := protodelim.MarshalTo(conn, request); err != nil {
		return nil, fmt.Errorf("the custodian: %w", err)
	}
	reply := &custodianpb.Reply{}
	options := protodelim.UnmarshalOptions{MaxSize: MaxReply}
	if err := options.UnmarshalFrom(bufio.NewReader(conn), reply); err != nil {
		return nil, fmt.Errorf("the custodian's reply: %w", err)
	}
	if refused := reply.GetRefused(); refused != nil {
		return nil, &Refused{Reason: refused.GetReason(), Detail: refused.GetDetail()}
	}
	return reply, nil
}

// Certificate is the chain a slot holds, each certificate DER, the leaf first.
func (c *Client) Certificate(slot string) ([][]byte, error) {
	reply, err := c.ask(&custodianpb.Request{Request: &custodianpb.Request_Certificate{Certificate: slot}})
	if err != nil {
		return nil, err
	}
	rest := []byte(reply.GetCertificate())
	var chain [][]byte
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			chain = append(chain, block.Bytes)
		}
	}
	if len(chain) == 0 {
		return nil, errors.New("the custodian's reply holds no certificate")
	}
	return chain, nil
}

// Sign is the slot's key's signature over message, whole: the custodian hashes it as the key's algorithm does.
func (c *Client) Sign(slot string, message []byte) ([]byte, error) {
	request := &custodianpb.Request{Request: &custodianpb.Request_Sign{Sign: &custodianpb.Sign{Slot: slot, Message: message}}}
	reply, err := c.ask(request)
	if err != nil {
		return nil, err
	}
	signature := reply.GetSignature()
	if len(signature) == 0 {
		return nil, errors.New("the custodian's reply holds no signature")
	}
	return signature, nil
}

// TLSCertificate is the slot's certificate, its key a Signer that asks the custodian: what a TLS client or server
// presents, holding no key.
func (c *Client) TLSCertificate(slot string) (*tls.Certificate, error) {
	chain, err := c.Certificate(slot)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, fmt.Errorf("the slot's certificate: %w", err)
	}
	public, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("the slot's certificate is not for an ECDSA key")
	}
	return &tls.Certificate{Certificate: chain, PrivateKey: &Signer{client: c, slot: slot, public: public}, Leaf: leaf}, nil
}

// Signer is a slot's key as Go's TLS takes one: it signs whole messages (crypto.MessageSigner), never a digest, since
// the custodian hashes what it signs, and only a TLS 1.3 CertificateVerify input.
type Signer struct {
	client *Client
	slot   string
	public *ecdsa.PublicKey
}

func (s *Signer) Public() crypto.PublicKey { return s.public }

// Sign refuses a digest: the custodian signs the message itself.
func (s *Signer) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("the custodian signs whole messages, not digests")
}

// SignMessage signs a TLS 1.3 CertificateVerify input, and nothing else.
func (s *Signer) SignMessage(_ io.Reader, message []byte, _ crypto.SignerOpts) ([]byte, error) {
	if !IsCertificateVerify(message) {
		return nil, errors.New("only a TLS 1.3 CertificateVerify input is signed")
	}
	return s.client.Sign(s.slot, message)
}

var (
	clientContext = []byte("TLS 1.3, client CertificateVerify\x00")
	serverContext = []byte("TLS 1.3, server CertificateVerify\x00")
)

// IsCertificateVerify is whether message is what TLS 1.3 signs in a CertificateVerify (RFC 8446, 4.4.3): 64 spaces, a
// client's or server's context, then the transcript's hash, 32 or 48 bytes.
func IsCertificateVerify(message []byte) bool {
	hashed := len(message) - 64 - len(clientContext)
	if hashed != 32 && hashed != 48 {
		return false
	}
	if !bytes.Equal(message[:64], bytes.Repeat([]byte{' '}, 64)) {
		return false
	}
	context := message[64 : 64+len(clientContext)]
	return bytes.Equal(context, clientContext) || bytes.Equal(context, serverContext)
}
