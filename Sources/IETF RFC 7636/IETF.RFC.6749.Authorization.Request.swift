public import IETF_RFC_6749

extension IETF.RFC.`6749`.Authorization.Request {

    public init(
        clientID: IETF.RFC.`6749`.Client.Identifier,
        redirectURI: IETF.RFC.`3986`.URI? = nil,
        scope: IETF.RFC.`6749`.Scope? = nil,
        state: IETF.RFC.`6749`.State? = nil,
        challenge: IETF.RFC.`7636`.Code.Challenge,
        extensions: [IETF.RFC.`6749`.Parameter] = []
    ) throws(IETF.RFC.`6749`.Error) {
        try IETF.RFC.`7636`.Grammar.check(
            extensions: extensions,
            against: [
                IETF.RFC.`7636`.Code.Challenge.parameter,
                IETF.RFC.`7636`.Code.Challenge.Method.parameter,
            ]
        )
        try self.init(
            clientID: clientID,
            redirectURI: redirectURI,
            scope: scope,
            state: state,
            extensions: challenge.parameters + extensions
        )
    }

    public var challenge: IETF.RFC.`7636`.Code.Challenge? {
        get throws(IETF.RFC.`6749`.Error) {
            let value = try IETF.RFC.`7636`.Grammar.value(IETF.RFC.`7636`.Code.Challenge.parameter, in: extensions)
            let method = try IETF.RFC.`7636`.Grammar.value(IETF.RFC.`7636`.Code.Challenge.Method.parameter, in: extensions)
            guard let value else {
                if method != nil { throw .missingParameter(IETF.RFC.`7636`.Code.Challenge.parameter) }
                return nil
            }
            return try IETF.RFC.`7636`.Code.Challenge(
                value,
                method: method.map { name throws(IETF.RFC.`6749`.Error) in
                    try IETF.RFC.`7636`.Code.Challenge.Method(name)
                } ?? .default
            )
        }
    }
}
