// Ed25519 release-key utility. Private keys are raw 32-byte files; never commit one.
import CryptoKit
import Darwin
import Foundation
import Security

let keychainService = "com.nininunz.dynject.engine.release.v1"
let keychainAccount = "ed25519-private"

func keychainQuery() -> [CFString: Any] {
    [kSecClass: kSecClassGenericPassword,
     kSecAttrService: keychainService,
     kSecAttrAccount: keychainAccount]
}

func keychainPrivate() throws -> Curve25519.Signing.PrivateKey {
    var query = keychainQuery()
    query[kSecReturnData] = true
    query[kSecMatchLimit] = kSecMatchLimitOne
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    guard status == errSecSuccess, let raw = item as? Data, raw.count == 32 else {
        try fail("cannot read release key from Keychain (OSStatus \(status))")
    }
    return try Curve25519.Signing.PrivateKey(rawRepresentation: raw)
}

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
    case "keychain-generate" where a.count == 2:
        let key = Curve25519.Signing.PrivateKey()
        var query = keychainQuery()
        query[kSecValueData] = key.rawRepresentation
        query[kSecAttrSynchronizable] = false
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { try fail("could not create release key in Keychain (OSStatus \(status)); existing key is never replaced") }
        try writeNew(a[1], data: key.publicKey.rawRepresentation, mode: 0o644)
        print("Keychain release key created; public key sha256: \(fingerprint(key.publicKey.rawRepresentation))")
    case "keychain-public" where a.count == 2:
        let key = try keychainPrivate()
        try writeNew(a[1], data: key.publicKey.rawRepresentation, mode: 0o644)
        print("public key sha256: \(fingerprint(key.publicKey.rawRepresentation))")
    case "sign-keychain" where a.count == 3:
        let key = try keychainPrivate()
        let message = try readRegular(a[1], maxBytes: 64 * 1024)
        let signature = try key.signature(for: message)
        guard key.publicKey.isValidSignature(signature, for: message) else { try fail("self-verification failed") }
        try writeNew(a[2], data: signature, mode: 0o644)
        print("public key sha256: \(fingerprint(key.publicKey.rawRepresentation))")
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
        try fail("usage: crypto.swift keychain-generate PUBLIC_KEY | keychain-public PUBLIC_KEY | sign-keychain MANIFEST SIGNATURE | generate TEST_KEY_DIRECTORY | sign PRIVATE_KEY MANIFEST SIGNATURE | verify PUBLIC_KEY MANIFEST SIGNATURE")
    }
}

do { try run() } catch {
    fputs("release crypto: \(error)\n", stderr)
    exit(1)
}
