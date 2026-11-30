// Ed25519 release-key utility. Private keys are raw 32-byte files; never commit one.
import CryptoKit
import Darwin
import Foundation

enum ToolError: Error, CustomStringConvertible {
    case message(String)
    var description: String { if case .message(let s) = self { return s }; return "unknown error" }
}

func fail(_ s: String) throws -> Never { throw ToolError.message(s) }

func readRegular(_ path: String, maxBytes: Int, privateKey: Bool = false) throws -> Data {
    let fd = open(path, O_RDONLY | O_NOFOLLOW)
    guard fd >= 0 else { try fail("cannot open \(path)") }
    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    var st = stat()
    guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG,
          st.st_size >= 0, st.st_size <= maxBytes else { try fail("invalid file: \(path)") }
    if privateKey {
        guard st.st_uid == getuid(), (st.st_mode & 0o077) == 0 else {
            try fail("private key must be owned by you and inaccessible to group and other")
        }
    }
    let data = try handle.readToEnd() ?? Data()
    guard data.count <= maxBytes else { try fail("file grew beyond limit: \(path)") }
    return data
}

func writeNew(_ path: String, data: Data, mode: mode_t) throws {
    let fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode)
    guard fd >= 0 else { try fail("output already exists or cannot be created: \(path)") }
    var complete = false
    defer {
        close(fd)
        if !complete { unlink(path) }
    }
    let count = data.withUnsafeBytes { bytes -> Int in
        guard let base = bytes.baseAddress else { return 0 }
        var written = 0
        while written < bytes.count {
            let n = Darwin.write(fd, base.advanced(by: written), bytes.count - written)
            if n <= 0 { return written }
            written += n
        }
        return written
    }
    guard count == data.count, fsync(fd) == 0 else { try fail("could not write \(path)") }
    complete = true
}

func fingerprint(_ data: Data) -> String {
    SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
}

func run() throws {
    let a = Array(CommandLine.arguments.dropFirst())
    switch a.first {
    case "generate" where a.count == 2:
        let dir = a[1]
        guard mkdir(dir, 0o700) == 0 else { try fail("key directory must not exist: \(dir)") }
        let key = Curve25519.Signing.PrivateKey()
        try writeNew(dir + "/private.key", data: key.rawRepresentation, mode: 0o600)
        try writeNew(dir + "/public.key", data: key.publicKey.rawRepresentation, mode: 0o644)
        print("public key sha256: \(fingerprint(key.publicKey.rawRepresentation))")
    case "sign" where a.count == 4:
        let secret = try readRegular(a[1], maxBytes: 32, privateKey: true)
        guard secret.count == 32 else { try fail("private key must be exactly 32 bytes") }
        let message = try readRegular(a[2], maxBytes: 64 * 1024)
        let key = try Curve25519.Signing.PrivateKey(rawRepresentation: secret)
        let signature = try key.signature(for: message)
        guard key.publicKey.isValidSignature(signature, for: message) else { try fail("self-verification failed") }
        try writeNew(a[3], data: signature, mode: 0o644)
        print("public key sha256: \(fingerprint(key.publicKey.rawRepresentation))")
    case "verify" where a.count == 4:
        let publicKey = try readRegular(a[1], maxBytes: 32)
        let message = try readRegular(a[2], maxBytes: 64 * 1024)
        let signature = try readRegular(a[3], maxBytes: 64)
        guard publicKey.count == 32, signature.count == 64 else { try fail("invalid public key or signature length") }
        let key = try Curve25519.Signing.PublicKey(rawRepresentation: publicKey)
        guard key.isValidSignature(signature, for: message) else { try fail("signature verification failed") }
        print("signature verified; public key sha256: \(fingerprint(publicKey))")
    default:
        try fail("usage: crypto.swift generate KEY_DIRECTORY | sign PRIVATE_KEY MANIFEST SIGNATURE | verify PUBLIC_KEY MANIFEST SIGNATURE")
    }
}

do { try run() } catch {
    fputs("release crypto: \(error)\n", stderr)
    exit(1)
}
