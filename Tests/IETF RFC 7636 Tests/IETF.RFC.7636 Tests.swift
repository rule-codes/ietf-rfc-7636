import IETF_RFC_7636
import Testing

enum `IETF.RFC.7636 Tests` {}

extension `IETF.RFC.7636 Tests` {
    @Suite struct `RFC Example` {}
    @Suite struct Unit {}
    @Suite struct `Edge Case` {}
}

extension `IETF.RFC.7636 Tests` {

    typealias Code = IETF.RFC.`7636`.Code

    static let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

    static let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

    static let octets: [UInt8] = [
        116, 24, 223, 180, 151, 153, 224, 37, 79, 250, 96, 125, 216, 173,
        187, 186, 22, 212, 37, 77, 105, 214, 191, 240, 91, 88, 5, 88, 83,
        132, 141, 121,
    ]

    static func uri(_ string: String) throws(IETF.RFC.`3986`.Error) -> IETF.RFC.`3986`.URI {
        try IETF.RFC.`3986`.URI(string)
    }
}

extension `IETF.RFC.7636 Tests`.`RFC Example` {

    @Test
    func `Appendix B octets give the verifier`() throws {
        let verifier = try `IETF.RFC.7636 Tests`.Code.Verifier(
            bytes: `IETF.RFC.7636 Tests`.octets.map(Byte.init(bitPattern:))
        )
        #expect(verifier.rawValue == `IETF.RFC.7636 Tests`.verifier)
    }

    @Test
    func `Appendix B verifier gives the S256 challenge`() throws {
        let verifier = try `IETF.RFC.7636 Tests`.Code.Verifier(`IETF.RFC.7636 Tests`.verifier)
        let challenge = `IETF.RFC.7636 Tests`.Code.Challenge(verifier: verifier, method: .s256)
        #expect(challenge.rawValue == `IETF.RFC.7636 Tests`.challenge)
        #expect(challenge.method.rawValue == "S256")
        #expect(challenge.isVerified(by: verifier))
    }
}

extension `IETF.RFC.7636 Tests`.Unit {

    @Test
    func `plain challenge equals the verifier`() throws {
        let verifier = try `IETF.RFC.7636 Tests`.Code.Verifier(`IETF.RFC.7636 Tests`.verifier)
        let challenge = `IETF.RFC.7636 Tests`.Code.Challenge(verifier: verifier, method: .plain)
        #expect(challenge.rawValue == verifier.rawValue)
        #expect(challenge.isVerified(by: verifier))
    }

    @Test
    func `challenge is not verified by another verifier`() throws {
        let verifier = try `IETF.RFC.7636 Tests`.Code.Verifier(String(repeating: "a", count: 43))
        let challenge = try `IETF.RFC.7636 Tests`.Code.Challenge(`IETF.RFC.7636 Tests`.challenge, method: .s256)
        #expect(!challenge.isVerified(by: verifier))
    }

    @Test
    func `authorization request carries the challenge`() throws {
        let verifier = try `IETF.RFC.7636 Tests`.Code.Verifier(`IETF.RFC.7636 Tests`.verifier)
        let request = try IETF.RFC.`7636`.Authorization.request(
            clientID: .init("s6BhdRkqt3"),
            redirectURI: `IETF.RFC.7636 Tests`.uri("https://client.example.com/cb"),
            state: .init("xyz"),
            challenge: .init(verifier: verifier)
        )
        let uri = request.uri(endpoint: try `IETF.RFC.7636 Tests`.uri("https://server.example.com/authorize"))
        #expect(
            uri.value
                == "https://server.example.com/authorize?response_type=code&client_id=s6BhdRkqt3"
                + "&redirect_uri=https%3A%2F%2Fclient.example.com%2Fcb&state=xyz"
                + "&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256"
        )
        let read = try IETF.RFC.`6749`.Authorization.Request(uri: uri)
        #expect(read == request)
        #expect(try IETF.RFC.`7636`.Authorization.challenge(in: read) == .init(verifier: verifier, method: .s256))
    }

    @Test
    func `authorization request without a method uses plain`() throws {
        let request = try IETF.RFC.`6749`.Authorization.Request(
            query: "response_type=code&client_id=s6BhdRkqt3&code_challenge=\(`IETF.RFC.7636 Tests`.verifier)"
        )
        let challenge = try #require(try IETF.RFC.`7636`.Authorization.challenge(in: request))
        #expect(challenge.method == .plain)
        #expect(challenge.rawValue == `IETF.RFC.7636 Tests`.verifier)
    }

    @Test
    func `authorization request without PKCE has no challenge`() throws {
        let request = try IETF.RFC.`6749`.Authorization.Request(clientID: .init("s6BhdRkqt3"))
        #expect(try IETF.RFC.`7636`.Authorization.challenge(in: request) == nil)
    }

    @Test
    func `token request carries the verifier`() throws {
        let verifier = try `IETF.RFC.7636 Tests`.Code.Verifier(`IETF.RFC.7636 Tests`.verifier)
        let request = try IETF.RFC.`7636`.Token.request(
            code: .init("SplxlOBeZQQYbYS6WxSbIA"),
            redirectURI: `IETF.RFC.7636 Tests`.uri("https://client.example.com/cb"),
            verifier: verifier
        )
        #expect(
            request.body
                == "grant_type=authorization_code&code=SplxlOBeZQQYbYS6WxSbIA"
                + "&redirect_uri=https%3A%2F%2Fclient.example.com%2Fcb"
                + "&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        )
        let read = try IETF.RFC.`6749`.Token.Request(body: request.body)
        #expect(read == request)
        #expect(try IETF.RFC.`7636`.Token.verifier(in: read) == verifier)
    }

    @Test
    func `token request without PKCE has no verifier`() throws {
        let request = try IETF.RFC.`6749`.Token.Request(code: .init("SplxlOBeZQQYbYS6WxSbIA"))
        #expect(try IETF.RFC.`7636`.Token.verifier(in: request) == nil)
    }
}

extension `IETF.RFC.7636 Tests`.`Edge Case` {

    @Test(arguments: [42, 129, 0])
    func `verifier of the wrong length is refused`(length: Int) {
        #expect(throws: IETF.RFC.`6749`.Error.self) {
            try `IETF.RFC.7636 Tests`.Code.Verifier(String(repeating: "a", count: length))
        }
    }

    @Test(arguments: [43, 128])
    func `verifier at the length limits is accepted`(length: Int) throws {
        let value = String(repeating: "~", count: length)
        let verifier = try `IETF.RFC.7636 Tests`.Code.Verifier(value)
        #expect(verifier.rawValue == value)
    }

    @Test(arguments: ["+", "/", "=", " ", "%", "é"])
    func `verifier with a character outside the set is refused`(character: String) {
        let value = String(`IETF.RFC.7636 Tests`.verifier.dropLast()) + character
        #expect(throws: IETF.RFC.`6749`.Error.self) {
            try `IETF.RFC.7636 Tests`.Code.Verifier(value)
        }
    }

    @Test(arguments: [31, 97])
    func `verifier from too few or too many octets is refused`(count: Int) {
        #expect(throws: IETF.RFC.`6749`.Error.self) {
            try `IETF.RFC.7636 Tests`.Code.Verifier(bytes: [Byte](repeating: Byte(bitPattern: 0), count: count))
        }
    }

    @Test
    func `unknown or wrongly cased method is refused`() {
        #expect(throws: IETF.RFC.`6749`.Error.self) {
            try IETF.RFC.`7636`.Code.Challenge.Method("s256")
        }
        #expect(throws: IETF.RFC.`6749`.Error.self) {
            try IETF.RFC.`7636`.Authorization.challenge(
                in: IETF.RFC.`6749`.Authorization.Request(
                    query: "response_type=code&client_id=c&code_challenge=\(`IETF.RFC.7636 Tests`.challenge)"
                        + "&code_challenge_method=S512"
                )
            )
        }
    }

    @Test
    func `method without a challenge is refused`() throws {
        let request = try IETF.RFC.`6749`.Authorization.Request(
            query: "response_type=code&client_id=c&code_challenge_method=S256"
        )
        #expect(throws: IETF.RFC.`6749`.Error.missingParameter("code_challenge")) {
            try IETF.RFC.`7636`.Authorization.challenge(in: request)
        }
    }

    @Test
    func `repeated challenge is refused`() throws {
        let request = try IETF.RFC.`6749`.Authorization.Request(
            query: "response_type=code&client_id=c&code_challenge=\(`IETF.RFC.7636 Tests`.challenge)"
                + "&code_challenge=\(`IETF.RFC.7636 Tests`.challenge)"
        )
        #expect(throws: IETF.RFC.`6749`.Error.repeatedParameter("code_challenge")) {
            try IETF.RFC.`7636`.Authorization.challenge(in: request)
        }
    }

    @Test
    func `challenge given twice when building is refused`() throws {
        let verifier = try `IETF.RFC.7636 Tests`.Code.Verifier(`IETF.RFC.7636 Tests`.verifier)
        #expect(throws: IETF.RFC.`6749`.Error.repeatedParameter("code_challenge")) {
            try IETF.RFC.`7636`.Authorization.request(
                clientID: .init("c"),
                challenge: .init(verifier: verifier),
                extensions: [.init(name: "code_challenge", value: "x")]
            )
        }
    }

    @Test
    func `invalid verifier in a token request is refused`() throws {
        let request = try IETF.RFC.`6749`.Token.Request(body: "grant_type=authorization_code&code=c&code_verifier=short")
        #expect(throws: IETF.RFC.`6749`.Error.self) {
            try IETF.RFC.`7636`.Token.verifier(in: request)
        }
    }
}

extension `IETF.RFC.7636 Tests`.Unit {

    @Test
    func `a challenge is written as its value, as an authorization request carries it`() throws {
        let tests = `IETF.RFC.7636 Tests`.self
        let challenge = try tests.Code.Challenge(tests.challenge, method: .s256)
        #expect(String(describing: challenge) == tests.challenge)
    }
}
