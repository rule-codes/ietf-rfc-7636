public import Byte
internal import FIPS_180_4
internal import IETF_RFC_4648
public import IETF_RFC_6749

extension IETF.RFC.`7636`.Code {

    /// A code verifier (section 4.1): 43 to 128 characters from the unreserved set.
    public struct Verifier: Hashable, Sendable {

        public let rawValue: String

        /// Accepts `rawValue` when it has 43 to 128 unreserved characters, and throws otherwise.
        public init(_ rawValue: String) throws(IETF.RFC.`6749`.Error) {
            try IETF.RFC.`7636`.Grammar.check(rawValue, parameter: "code_verifier")
            self.rawValue = rawValue
        }

        /// The verifier that is the base64url encoding, without padding, of `bytes` (section 4.1).
        ///
        /// The caller supplies the random bytes. Section 4.1 recommends 32 octets, which give 43 characters.
        /// 32 to 96 octets give a verifier of a permitted length; other counts throw.
        public init(bytes: some Swift.Collection<Byte>) throws(IETF.RFC.`6749`.Error) {
            try self.init(String.base64URL(bytes))
        }
    }
}

extension IETF.RFC.`7636`.Code.Verifier {

    public static let parameter = "code_verifier"
}

extension IETF.RFC.`7636`.Code.Verifier {

    /// The challenge that `method` derives from this verifier (section 4.2).
    func challenge(method: IETF.RFC.`7636`.Code.Challenge.Method) -> String {
        switch method {
        case .plain:
            return rawValue

        case .s256:
            let digest = NIST.FIPS.`180`.`4`.SHA256.digest([Byte](utf8: rawValue))
            return String.base64URL(digest.bytes)
        }
    }
}

extension IETF.RFC.`7636`.Code.Verifier: CustomStringConvertible {
    public var description: String { rawValue }
}
