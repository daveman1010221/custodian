package custodian

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func certificateVerify(context []byte, hashed int) []byte {
	return append(append(bytes.Repeat([]byte{' '}, 64), context...), make([]byte, hashed)...)
}

func TestOnlyACertificateVerifyInputIsSigned(t *testing.T) {
	for _, hashed := range []int{32, 48} {
		for _, context := range [][]byte{clientContext, serverContext} {
			if !IsCertificateVerify(certificateVerify(context, hashed)) {
				t.Errorf("a %d-byte hash under %q refused", hashed, context)
			}
		}
	}
	for _, message := range [][]byte{nil, []byte("a record"), certificateVerify(clientContext, 47), certificateVerify([]byte("TLS 1.3, other CertificateVerify\x00x"), 48)} {
		if IsCertificateVerify(message) {
			t.Errorf("%q taken", message)
		}
	}
}

func TestAKeyReferenceNamesItsSlotAndAKeyDoesNot(t *testing.T) {
	for text, want := range map[string]string{"custodian:kubelet-client": "kubelet-client", "custodian:kube-proxy\n": "kube-proxy"} {
		if got, ok := SlotOf([]byte(text)); !ok || got != want {
			t.Errorf("%q: %q %v", text, got, ok)
		}
	}
	for _, text := range []string{"/etc/kubernetes/pki/kubelet.key", "custodian:", "custodian:Kubelet", "-----BEGIN EC PRIVATE KEY-----\n"} {
		if _, ok := SlotOf([]byte(text)); ok {
			t.Errorf("%q taken as a slot", text)
		}
	}
	dir := t.TempDir()
	reference := filepath.Join(dir, "kubelet-serving.key")
	key := filepath.Join(dir, "real.key")
	_ = os.WriteFile(reference, []byte("custodian:kubelet-serving\n"), 0o600)
	_ = os.WriteFile(key, []byte("-----BEGIN EC PRIVATE KEY-----\nMIGkAgEBBDA...\n-----END EC PRIVATE KEY-----\n"), 0o600)
	if slot, ok := SlotOfFile(reference); !ok || slot != "kubelet-serving" {
		t.Errorf("the reference file: %q %v", slot, ok)
	}
	for _, path := range []string{key, filepath.Join(dir, "absent"), ""} {
		if _, ok := SlotOfFile(path); ok {
			t.Errorf("%q taken as a slot", path)
		}
	}
}

func TestASignerSignsNoDigest(t *testing.T) {
	if _, err := (&Signer{}).Sign(nil, make([]byte, 48), nil); err == nil {
		t.Error("a digest was taken")
	}
	if _, err := (&Signer{}).SignMessage(nil, []byte("a record"), nil); err == nil {
		t.Error("something other than a handshake was taken")
	}
}
