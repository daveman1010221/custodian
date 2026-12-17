# The custodian's protocol: one Request, one Reply, each a Cap'n Proto message in the standard stream framing, over a
# Unix socket. A connection carries requests one after another, each answered before the next is read. Who asks is the
# kernel's to say (the socket's peer credentials), never the message's.
#
# Fields and union members are appended, never renumbered or removed: a client built against an older schema keeps
# working.
@0xa2d4d63b4e9ffdf7;

struct Request {
  union {
    # The authorities a slot's certificate must chain to, PEM, one or more: pinned once, before any certificate is
    # installed. An installer's.
    anchors @0 :Text;
    # A new key in a slot, and a certificate request for it naming this subject. Whatever the slot held goes. An
    # installer's.
    makeRequest @1 :MakeRequest;
    # The certificate for a slot's key, PEM, the leaf first: checked against the key, the subject the request named,
    # the time, and the anchors. An installer's.
    install @2 :Install;
    # The certificate chain a slot holds, PEM. A signer's or an installer's.
    certificate @3 :Text;
    # A signature by a slot's key over a message, whole: the custodian hashes it as the key's algorithm does. A signer's.
    sign @4 :Sign;
    # The slot's public key, as a SubjectPublicKeyInfo (DER). A signer's or an installer's.
    publicKey @5 :Text;
  }
}

struct MakeRequest {
  slot @0 :Text;
  commonName @1 :Text;
  # At most one: a subject holds one organization here.
  organizations @2 :List(Text);
  dnsNames @3 :List(Text);
  # IPv4 or IPv6 addresses, as text.
  addresses @4 :List(Text);
}

struct Install {
  slot @0 :Text;
  chain @1 :Text;
}

struct Sign {
  slot @0 :Text;
  message @1 :Data;
}

struct Reply {
  union {
    done @0 :Void;
    request @1 :Text;
    certificate @2 :Text;
    signature @3 :Data;
    publicKey @4 :Data;
    refused @5 :Refusal;
  }
}

struct Refusal {
  reason @0 :Reason;
  # Why, in words, for a log; never a secret.
  detail @1 :Text;

  enum Reason {
    # The caller may not ask this of this slot.
    notPermitted @0;
    noSuchSlot @1;
    # The slot has no key yet: make a request first.
    noKey @2;
    # The slot's key has no certificate yet.
    noCertificate @3;
    # The certificate is not for the slot's key, its subject, now, or the anchors.
    badCertificate @4;
    badRequest @5;
    # The slot signs only a TLS 1.3 CertificateVerify input, and this is not one.
    notTls13 @6;
    # No authority is pinned yet.
    noAnchors @7;
    # The authorities are pinned already.
    anchorsPinned @8;
  }
}
