# custodian

A key custodian. It makes keys and holds them in its own memory, locked so that it never reaches swap, and never writes
them anywhere. Callers ask it, over a Unix socket, to sign with them; who is asking is what the kernel says (the socket's
peer credentials), never what the caller says.

Its keys live in slots, which a configuration defines:

```toml
socket = "/run/custodian/custodian.sock"
socket-group = 971      # the group that reaches the socket beside its owner
installers = [971]      # who may pin the authorities

[[slot]]
name = "kubelet-client"
algorithm = "p384"      # or "p256"
signers = [0]           # who may sign with its key, and read its certificate
installers = [971]      # who may make its key and install its certificate
signs = "tls13"         # only TLS 1.3 handshakes (the default), or "anything"
```

What it does, and the rules it holds to:

- **The authorities are pinned once**, by an installer, before any certificate is installed: the CAs a slot's
  certificate must be signed by.
- **A slot's key is made in the custodian**, with a certificate request for the subject the installer names. Making a
  new key drops whatever the slot held.
- **A certificate is installed only for its slot's own key**, for the subject its request named exactly, valid now, not
  a CA, and signed by a pinned authority.
- **A key signs only once its certificate is installed**, and only for a slot's signers. A slot limited to handshakes
  signs only a TLS 1.3 CertificateVerify input, so nothing it signs can pass as anything else.

The protocol is Cap'n Proto (`schema/custodian.capnp`): one request, one reply, each a message in the standard stream
framing, over the socket. The schema is the one definition; each client is generated from it.

Licensed under the Apache License, Version 2.0.
