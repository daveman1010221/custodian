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

## Running it

```sh
custodian serve --config custodian.toml                      # as root, or the user its slots are for
custodian anchors < authorities.pem                          # an installer: pin the authorities, once
custodian request --slot kubelet-client --common-name system:node:w-1 --organization system:nodes > csr.pem
custodian install --slot kubelet-client < certificate.pem    # the leaf first
custodian certificate --slot kubelet-client                  # a signer or installer: the chain it holds
```

`serve` holds its own process before it answers anyone:

- **Its memory is locked**, every page now and later, so no key reaches swap; it will not run without that. It raises
  its memory-lock limit as far as it may, and refuses to start, naming both numbers, if that cannot cover the 8 MiB it
  locks at most (`LimitMEMLOCK=` for a service, `--ulimit memlock=` for a container). It serves on four workers made
  once, with one allocator arena, so what it locks stays that size however many callers come.
- **It is sealed:** not dumpable (no core file, and neither its memory nor its environment readable by its own user),
  no new privileges, and every capability given up but CAP_SYS_PTRACE (the bounding set emptied of the rest too, where it
  runs as root). Reading a caller's executable is a ptrace read, which the kernel grants without that capability only
  over a caller holding none the custodian lacks, and a root caller holds them all; everything else it would allow
  (ptrace, other processes' memory, their files under /proc) is refused by seccomp, and any attach by the machine's
  `kernel.yama.ptrace_scope = 3`.
- **It is confined:** seccomp refuses new programs, debugging, other processes' memory, executable memory, kernel
  modules, BPF, any new socket or connection, and any file opened, made, removed or changed once its socket is bound.
  (Not Landlock: a Landlock domain would keep it from reading a caller's executable, which naming a caller by its
  program needs.)
- **A caller may be named by its program**, not only its UID: `{ uid = 0, program = "/nix/store/…/bin/kubelet" }`. The
  custodian reads the caller's executable from the kernel at each request, and confirms with a pidfd that it is still
  the process that connected; a caller it cannot confirm so is not admitted. On a Nix system the path names one build of
  one program, so a slot bound to it signs for that program alone. Run as root, it reads any caller's executable (with
  the CAP_SYS_PTRACE it keeps); run as another user, only the executables of its own user's callers that hold no
  capability.

What it cannot hold off from inside: a process with CAP_SYS_PTRACE in its user namespace may still ptrace it, unless the
machine sets `kernel.yama.ptrace_scope = 3`; and the kernel.

## Protocol

Protobuf (`proto/custodian.proto`): one request, one reply, each a message preceded by its length as a varint (the
standard length-delimited form), over the socket, under a limit of 1 MiB. The schema is the one definition: the Rust is
generated at build time (prost), and the Go is generated into `go/custodianpb` and committed, with a check that it still
matches the schema.

## Rust

The crate is the custodian (its `server` feature, on by default) and a client. A program that only asks the custodian
takes the client alone, with nothing but protobuf beneath it:

```toml
custodian = { git = "https://github.com/daveman1010221/custodian", default-features = false, features = ["rustls"] }
```

`custodian::client::Client` asks it; with the `rustls` feature, `custodian::rustls::ClientCertificate` is a rustls
client certificate resolver whose certificate and key are a slot's, asked of the custodian at each handshake, and
`custodian::rustls::slot_of` reads a key reference (`custodian:<slot>`) where a key would be.

## Go

`github.com/daveman1010221/custodian/go` is a client: a slot's certificate, and a `crypto.Signer` (a
`crypto.MessageSigner`, as Go's TLS uses) whose key the custodian holds, signing only TLS 1.3 handshakes. A key
reference, `custodian:<slot>`, stands where a key file would, so a program that loads keys from files can be pointed at
the custodian instead. It depends only on `google.golang.org/protobuf`, at the version Kubernetes vendors.

Licensed under the Apache License, Version 2.0.
