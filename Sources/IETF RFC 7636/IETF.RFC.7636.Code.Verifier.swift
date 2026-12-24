public import Byte
internal import IETF_RFC_4648
public import IETF_RFC_6749
internal import NIST_FIPS_180

extension IETF.RFC.`7636`.Code {

    @frozen public struct Verifier: Hashable {

        public let rawValue: String

        public init(_ rawValue: String) throws(IETF.RFC.`6749`.Error) {
            try IETF.RFC.`7636`.Grammar.check(rawValue, parameter: "code_verifier")
            self.rawValue = rawValue
        }

        public init(bytes: some Swift.Collection<Byte>) throws(IETF.RFC.`6749`.Error) {
            try self.init([Byte](bytes).base64URL.encoded(padding: .omitted))
        }
    }
}

extension IETF.RFC.`7636`.Code.Verifier {

    public static let parameter = "code_verifier"
}

extension IETF.RFC.`7636`.Code.Verifier {

    func challenge(method: IETF.RFC.`7636`.Code.Challenge.Method) -> String {
        switch method {
        case .plain:
            return rawValue

        case .s256:
            let digest = NIST.FIPS.`180`.SHA256.digest([Byte](utf8: rawValue))
            return String.base64URL(digest.bytes, padding: .omitted)
        }
    }
}

extension IETF.RFC.`7636`.Code.Verifier {
    public var parameters: [IETF.RFC.`6749`.Parameter] {
        [.init(name: Self.parameter, value: rawValue)]
    }
}
