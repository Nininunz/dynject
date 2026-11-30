// Ed25519 release-key utility. Private keys are raw 32-byte files; never commit one.
import CryptoKit
import CommonCrypto
import Darwin
import Foundation
import Security

let keychainService = "com.nininunz.dynject.engine.release.v1"
let keychainAccount = "ed25519-private"
let pinnedFingerprint = "1bfdef7ac53f10fbba710dc4e41d2177fd60814c53918ed88caf8ddf405e5dba"
let backupMagic = Data("DYKEY1\n".utf8)
let backupIterations: UInt32 = 600_000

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

func storeKeychain(_ key: Curve25519.Signing.PrivateKey) throws {
    var query = keychainQuery()
    query[kSecValueData] = key.rawRepresentation
    query[kSecAttrSynchronizable] = false
    let status = SecItemAdd(query as CFDictionary, nil)
    guard status == errSecSuccess else {
        try fail("could not create release key in Keychain (OSStatus \(status)); existing key is never replaced")
    }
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

func passphrase(_ prompt: String) throws -> String {
    var buffer = [CChar](repeating: 0, count: 1025)
    defer { buffer.withUnsafeMutableBytes { if let p = $0.baseAddress { _ = memset_s(p, $0.count, 0, $0.count) } } }
    guard readpassphrase(prompt, &buffer, buffer.count, RPP_REQUIRE_TTY) != nil else {
        try fail("a local Terminal is required to enter the backup passphrase")
    }
    let raw = buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
    guard let value = String(bytes: raw, encoding: .utf8) else { try fail("backup passphrase must be UTF-8") }
    guard value.utf8.count >= 16 && value.utf8.count <= 256 else {
        try fail("backup passphrase must be 16 to 256 UTF-8 bytes")
    }
    return value
}

func deriveBackupKey(password: String, salt: Data, iterations: UInt32) throws -> SymmetricKey {
    guard salt.count == 16, iterations == backupIterations else { try fail("unsupported backup parameters") }
    var derived = [UInt8](repeating: 0, count: 32)
    let result = password.withCString { secret in
        salt.withUnsafeBytes { saltBytes in
            CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), secret, password.utf8.count,
                                  saltBytes.bindMemory(to: UInt8.self).baseAddress, salt.count,
                                  CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), iterations,
                                  &derived, derived.count)
        }
    }
    guard result == kCCSuccess else { try fail("backup key derivation failed") }
    let key = SymmetricKey(data: Data(derived))
    derived.withUnsafeMutableBytes { if let p = $0.baseAddress { _ = memset_s(p, $0.count, 0, $0.count) } }
    return key
}

func encryptBackup(_ secret: Data, password: String) throws -> Data {
    guard secret.count == 32 else { try fail("private key must be 32 bytes") }
    var salt = Data(count: 16)
    let randomStatus = salt.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!) }
    guard randomStatus == errSecSuccess else { try fail("could not generate backup salt") }
    let key = try deriveBackupKey(password: password, salt: salt, iterations: backupIterations)
    let sealed = try AES.GCM.seal(secret, using: key)
    guard let combined = sealed.combined else { try fail("could not encode encrypted backup") }
    let n = backupIterations
    return backupMagic + salt + Data([UInt8(n >> 24), UInt8((n >> 16) & 255), UInt8((n >> 8) & 255), UInt8(n & 255)]) + combined
}

func decryptBackup(_ data: Data, password: String) throws -> Curve25519.Signing.PrivateKey {
    guard data.count == backupMagic.count + 16 + 4 + 60,
          data.prefix(backupMagic.count) == backupMagic else { try fail("invalid encrypted backup format") }
    let start = backupMagic.count
    let salt = Data(data[start..<(start + 16)])
    let n = data[(start + 16)..<(start + 20)].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
    let key = try deriveBackupKey(password: password, salt: salt, iterations: n)
    let box = try AES.GCM.SealedBox(combined: Data(data[(start + 20)...]))
    let secret: Data
    do { secret = try AES.GCM.open(box, using: key) }
    catch { try fail("backup passphrase is wrong or backup is damaged") }
    guard secret.count == 32 else { try fail("invalid private key in backup") }
    return try Curve25519.Signing.PrivateKey(rawRepresentation: secret)
}

func checkBackupPath(_ path: String) throws {
    guard path.hasPrefix("/") else { try fail("backup path must be absolute") }
    let parent = URL(fileURLWithPath: path).deletingLastPathComponent().resolvingSymlinksInPath().path
    let components = Set(URL(fileURLWithPath: parent).pathComponents)
    guard !components.contains("dynject-fork"), !components.contains("dynject-upstream"),
          !components.contains("dynject-workbench") else {
        try fail("backup path must be absolute and outside project repositories")
    }
}

func run() throws {
    let a = Array(CommandLine.arguments.dropFirst())
    switch a.first {
    case "backup-keychain" where a.count == 2:
        try checkBackupPath(a[1])
        let key = try keychainPrivate()
        guard fingerprint(key.publicKey.rawRepresentation) == pinnedFingerprint else { try fail("Keychain item does not match pinned release key") }
        let first = try passphrase("New backup passphrase: ")
        let second = try passphrase("Repeat backup passphrase: ")
        guard first == second else { try fail("backup passphrases differ") }
        try writeNew(a[1], data: encryptBackup(key.rawRepresentation, password: first), mode: 0o600)
        let written = try readRegular(a[1], maxBytes: 1024, privateKey: true)
        guard try decryptBackup(written, password: first).publicKey.rawRepresentation == key.publicKey.rawRepresentation else {
            try fail("written backup did not verify")
        }
        print("encrypted key backup created; public key sha256: \(fingerprint(key.publicKey.rawRepresentation))")
    case "backup-selftest" where a.count == 1:
        let key = Curve25519.Signing.PrivateKey()
        let encrypted = try encryptBackup(key.rawRepresentation, password: "throwaway-backup-test-passphrase")
        let path = NSTemporaryDirectory() + "dynject-key-backup-selftest-" + UUID().uuidString
        defer { unlink(path) }
        try writeNew(path, data: encrypted, mode: 0o600)
        let stored = try readRegular(path, maxBytes: 1024, privateKey: true)
        guard try decryptBackup(stored, password: "throwaway-backup-test-passphrase").publicKey.rawRepresentation == key.publicKey.rawRepresentation,
              (try? decryptBackup(encrypted, password: "wrong-passphrase-12345")) == nil else {
            try fail("backup round trip or wrong-passphrase rejection failed")
        }
        var damaged = encrypted
        damaged[damaged.count - 1] ^= 1
        guard (try? decryptBackup(damaged, password: "throwaway-backup-test-passphrase")) == nil else {
            try fail("damaged backup was accepted")
        }
        print("encrypted backup round trip, wrong passphrase, and tampering checks passed")
    case "verify-backup" where a.count == 3:
        let encrypted = try readRegular(a[1], maxBytes: 1024)
        let expected = try readRegular(a[2], maxBytes: 32)
        guard fingerprint(expected) == pinnedFingerprint else { try fail("expected public key is not the pinned release key") }
        let key = try decryptBackup(encrypted, password: passphrase("Backup passphrase: "))
        guard key.publicKey.rawRepresentation == expected else { try fail("backup key does not match expected public key") }
        print("encrypted backup verified; public key sha256: \(fingerprint(expected))")
    case "restore-keychain" where a.count == 3:
        let encrypted = try readRegular(a[1], maxBytes: 1024)
        let expected = try readRegular(a[2], maxBytes: 32)
        guard fingerprint(expected) == pinnedFingerprint else { try fail("expected public key is not the pinned release key") }
        let key = try decryptBackup(encrypted, password: passphrase("Backup passphrase: "))
        guard key.publicKey.rawRepresentation == expected else { try fail("backup key does not match expected public key") }
        try storeKeychain(key)
        print("Keychain release key restored; public key sha256: \(fingerprint(expected))")
    case "keychain-generate" where a.count == 2:
        let key = Curve25519.Signing.PrivateKey()
        try storeKeychain(key)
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
        try fail("usage: crypto.swift backup-selftest | backup-keychain ENCRYPTED_FILE | verify-backup ENCRYPTED_FILE PUBLIC_KEY | restore-keychain ENCRYPTED_FILE PUBLIC_KEY | keychain-generate PUBLIC_KEY | keychain-public PUBLIC_KEY | sign-keychain MANIFEST SIGNATURE | generate TEST_KEY_DIRECTORY | sign PRIVATE_KEY MANIFEST SIGNATURE | verify PUBLIC_KEY MANIFEST SIGNATURE")
    }
}

do { try run() } catch {
    fputs("release crypto: \(error)\n", stderr)
    exit(1)
}
