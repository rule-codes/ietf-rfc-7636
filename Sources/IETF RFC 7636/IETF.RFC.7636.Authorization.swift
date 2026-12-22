public import IETF_RFC_6749

extension IETF.RFC.`7636` {

    @frozen public enum Authorization {}
}

extension IETF.RFC.`7636`.Authorization {

    public static func request(
        clientID: IETF.RFC.`6749`.Client.Identifier,
        redirectURI: IETF.RFC.`3986`.URI? = nil,
        scope: IETF.RFC.`6749`.Scope? = nil,
        state: IETF.RFC.`6749`.State? = nil,
        challenge: IETF.RFC.`7636`.Code.Challenge,
        extensions: [IETF.RFC.`6749`.Parameter] = []
    ) throws(IETF.RFC.`6749`.Error) -> IETF.RFC.`6749`.Authorization.Request {
        try IETF.RFC.`7636`.Grammar.check(
            extensions: extensions,
            against: [
                IETF.RFC.`7636`.Code.Challenge.parameter,
                IETF.RFC.`7636`.Code.Challenge.Method.parameter,
            ]
        )
        return try IETF.RFC.`6749`.Authorization.Request(
            clientID: clientID,
            redirectURI: redirectURI,
            scope: scope,
            state: state,
            extensions: challenge.parameters + extensions
        )
    }

    public static func challenge(
        in request: IETF.RFC.`6749`.Authorization.Request
    ) throws(IETF.RFC.`6749`.Error) -> IETF.RFC.`7636`.Code.Challenge? {
        let value = try IETF.RFC.`7636`.Grammar.value(
            IETF.RFC.`7636`.Code.Challenge.parameter,
            in: request.extensions
        )
        let method = try IETF.RFC.`7636`.Grammar.value(
            IETF.RFC.`7636`.Code.Challenge.Method.parameter,
            in: request.extensions
        )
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
