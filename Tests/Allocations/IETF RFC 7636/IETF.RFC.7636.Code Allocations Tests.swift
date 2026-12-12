#if (os(macOS) || os(Linux)) && !DEBUG
    import Benchmark
    import IETF_RFC_7636
    import Testing

    extension Allocations {
        @Test
        func `a valid challenge method makes no allocation`() {
            Self.record("IETF.RFC.`7636`.Code.Challenge.Method.init(_:)", expected: 0) {
                do { Benchmark.consume(try IETF.RFC.`7636`.Code.Challenge.Method("S256")) } catch {}
            }
        }

        @Test
        func `a valid challenge makes no allocation`() {
            Self.record("IETF.RFC.`7636`.Code.Challenge.init(_:method:)", expected: 0) {
                do { Benchmark.consume(try IETF.RFC.`7636`.Code.Challenge("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", method: .s256)) } catch {}
            }
        }

        @Test
        func `a valid verifier makes no allocation`() {
            Self.record("IETF.RFC.`7636`.Code.Verifier.init(_:)", expected: 0) {
                do { Benchmark.consume(try IETF.RFC.`7636`.Code.Verifier("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")) } catch {}
            }
        }
    }
#endif
