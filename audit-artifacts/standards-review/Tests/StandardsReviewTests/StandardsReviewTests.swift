import Foundation
import Testing

private struct ProbeError: Error, CustomStringConvertible {
    let description: String
}

private enum Fixture {
    // Only raw bytes are shared between concurrently running tests.
    static let data: Result<Data, ProbeError> = {
        let dir = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        process.arguments = [
            ProcessInfo.processInfo.environment["SEALLINK_REVIEW_PYTHON"] ?? "python3",
            dir.appendingPathComponent("observations.py").path,
        ]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = FileHandle.standardError
        do { try process.run() } catch { return .failure(ProbeError(description: "Cannot run probe: \(error)")) }
        let result = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            return .failure(ProbeError(description: "Probe failed before assertions: \(process.terminationStatus)"))
        }
        return .success(result)
    }()

    static func value<T>(_ path: String, _: T.Type) throws -> T {
        var node = try JSONSerialization.jsonObject(with: data.get())
        for k in path.split(separator: ".") {
            guard let next = (node as? [String: Any])?[String(k)] else {
                throw ProbeError(description: "Missing key in \(path): \(k)")
            }
            node = next
        }
        guard let value = node as? T else { throw ProbeError(description: "Wrong JSON type at \(path)") }
        return value
    }
}

@Suite struct PositiveControls {
    // Same input lineage, fresh state and full witness. A setup/crypto failure is not a normative counterexample.
    @Test func oneChargePerIndependentAccount() throws {
        for name in ["a", "b", "ac"] {
            #expect(try Fixture.value("quotas.\(name).verdict", String.self) == "ADMIT")
            #expect(try Fixture.value("quotas.\(name).both_wire_valid", Bool.self))
        }
        #expect(try Fixture.value("quotas.ab.both_wire_valid", Bool.self))
        #expect(try Fixture.value("restart.commitment_kept", Bool.self))
        #expect(try Fixture.value("restart.nonce_kept", Bool.self))
    }

    // The ordinary second checkpoint and a complete authenticated MTP prelude are valid controls.
    @Test func checkpointControls() throws {
        #expect(try Fixture.value("rbf.seq2.state_id_equal", Bool.self))
        #expect(try Fixture.value("rbf.seq3.denials_equal", Bool.self))
        #expect(try Fixture.value("rbf.seq3.batch_equal", Bool.self))
        #expect(try Fixture.value("spv.full_mtp.median_checks_at", [Int].self) == [11, 12])
        #expect(try Fixture.value("spv.whole_0_2.verdict", String.self) == "ADMIT")
        #expect(try Fixture.value("spv.control_0_1.verdict", String.self) == "ADMIT")
    }

    // Check previously failing honest operations and non-closing revocation; not a test of every fraud/guardian history.
    @Test func previousCandidateControls() throws {
        #expect(try Fixture.value("controls.authority.stronger_child.verdict", String.self) == "ADMIT")
        #expect(try Fixture.value("controls.authority.identity_attributes.guardian_seal_pk", String.self) == "ADMIT")
        for kind in ["auth", "devices", "certs", "members"] {
            #expect(try Fixture.value("controls.sparse.\(kind).matches", Bool.self))
        }
        #expect(try Fixture.value("controls.credentials.revoked.code", String.self) == "LOG_ENTRY_REVOKED")
        #expect(try Fixture.value("controls.credentials.revoked.closures", Int.self) == 0)
        #expect(try Fixture.value("controls.credentials.reinstated.verdict", String.self) == "ADMIT")
        #expect(try Fixture.value("controls.quorum.all_match", Bool.self))
        #expect(try Fixture.value("controls.gates.disagreements", [String].self).isEmpty)
        let cases = try Fixture.value("controls.forward_range", [String: [String]].self)
        #expect(cases.count == 11)
        for row in cases.values {
            #expect(row == ["ADMIT", "ORIGIN_STATUS_INCOMPLETE", "ORIGIN_STATUS_INCOMPLETE", "ORIGIN_STATUS_INCOMPLETE"])
        }
        #expect(try Fixture.value("ssh.preimage_bytes", Int.self) == 103)
    }
}

@Suite struct RequiredInvariants {
    // Two distinct structured quota keys each permit one read. The pair must permit the same read.
    @Test func quotaIdentityIsInjective() throws {
        #expect(try Fixture.value("quotas.ab.verdict", String.self) == "ADMIT")
    }

    // Same-ledger replay must retain the partition even before another external request is inspected.
    @Test func recoveredJournalKeepsItsLedger() throws {
        let after = try Fixture.value("restart.after", Any.self)
        #expect((after as? [String]) == (try Fixture.value("restart.before", [String].self)))
    }

    // The newly canonical manifest also omits auth; adopting it must not erase a witnessed removal.
    @Test func removedSetSurvivesRealignment() throws {
        #expect(try Fixture.value("manifest.replacement_accepted", Bool.self))
        #expect(try Fixture.value("manifest.removed_after", [String: Int].self) ==
                    Fixture.value("manifest.removed_before", [String: Int].self))
    }

    // An unchanged three-checkpoint logical history should remain identifiable across a fee-only rebuild.
    @Test func logicalRBFIdentityIsTransitive() throws {
        #expect(try Fixture.value("rbf.seq3.state_id_equal", Bool.self))
    }

    // A mature chain's first successor needs the whole prior median, not just the trusted header's timestamp.
    @Test func fullSPVVerdictImpliesContextualTimeChecks() throws {
        let admitted = try Fixture.value("spv.short_mtp.verdict", String.self) == "ADMIT"
        let checks = try Fixture.value("spv.short_mtp.median_checks_at", [Int].self)
        #expect(!admitted || checks == [11, 12])
    }

    // All walks in one legal two-handover call share one budget; use the default and observe only three visits.
    @Test func nestedWalksShareTheBudget() throws {
        let walks = try Fixture.value("budget.walks", [[String: Int]].self)
        try #require(walks.count == 2)
        let initial = try #require(walks[0]["starting_budget"])
        let used = try #require(walks[0]["visits"])
        #expect(walks[1]["starting_budget"] == initial - used)
    }

    // An avatar context label does not constitute an authenticator assertion or a request for a module.
    @Test func metadataLabelsDoNotSelectWebAuthn() throws {
        #expect(try Fixture.value("membership_gate.opaque_context_label.schema_pass", Bool.self))
        #expect(try Fixture.value("membership_gate.opaque_context_label.wire", String.self) == "ADMIT")
    }
}
