import json
import unittest

from criterion_oracles import parse_artifact_criterion, parse_proof_criterion
from demo import CRITERION, PATH, fixture_pair
from evidence_receipt import EvidenceReceipt
from offline_engine import Scope, fixture_path, fixture_record, independent_verdict, verify_observation


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.a, self.b = fixture_pair()

    def test_independent_match(self):
        self.assertEqual(independent_verdict(CRITERION, self.a, self.b), "PASS")

    def test_every_signed_field_mutation_refused(self):
        s, r, c, k = self.a
        changes = {"tool": "other", "tool_call_id": "other", "status": "error",
                   "result_bytes": r["result_bytes"] + 1, "result_hmac_sha256": "0"*64,
                   "parent_session_id": "other", "child_session_id": "other",
                   "run_id": "other", "receipt_hmac_sha256": "0"*64}
        for field, value in changes.items():
            with self.subTest(field=field):
                self.assertIsNone(verify_observation(s, {**r, field: value}, c, k))

    def test_exact_payload_mismatch(self):
        s, r, c, k = self.a
        self.assertIsNone(verify_observation(s, r, c.replace("2", "3"), k))

    def test_wrong_expected_scope(self):
        s, r, c, k = self.a
        self.assertIsNone(verify_observation(Scope(s.parent, s.child, "foreign", s.call), r, c, k))

    def test_wrong_key(self):
        s, r, c, _ = self.a
        self.assertIsNone(verify_observation(s, r, c, self.b[3]))

    def test_unsigned_extra_field_refused(self):
        s, r, c, k = self.a
        self.assertIsNone(verify_observation(s, {**r, "extra": True}, c, k))

    def test_independent_disagreement(self):
        s, _, _, k = self.b
        r, c = fixture_record(s, PATH, '{"count":3}', k)
        self.assertEqual(independent_verdict(CRITERION, self.a, (s, r, c, k)), "FAIL")

    def test_replay_same_observer(self):
        self.assertEqual(independent_verdict(CRITERION, self.a, self.a), "FAIL")

    def test_shared_key_disallowed(self):
        s, _, _, _ = self.b
        k = self.a[3]
        r, c = fixture_record(s, PATH, '{"count":2}', k)
        self.assertEqual(independent_verdict(CRITERION, self.a, (s, r, c, k)), "FAIL")

    def test_model_only_claim_never_verified(self):
        result = EvidenceReceipt.from_entry({"status":"completed","summary":"PASS",
                 "readback":"pretend","tool_trace":[{"tool":"read_file","status":"ok"}]})
        self.assertFalse(result.readback_matches_host_output)
        self.assertFalse(result.readback)
        self.assertTrue(result.unresolved)

    def test_original_duplicate_call_rejected(self):
        s, r, c, k = self.a
        result = EvidenceReceipt.from_host_tool_receipts(
            [r, r], key=k, expected_parent_session_id=s.parent,
            expected_child_session_id=s.child, expected_run_id=s.run,
            entry_status="completed", claimed_readback=c)
        self.assertEqual(result.status, "failed")

    def test_original_unmatched_claim_unresolved(self):
        s, r, _, k = self.a
        result = EvidenceReceipt.from_host_tool_receipts(
            [r], key=k, expected_parent_session_id=s.parent,
            expected_child_session_id=s.child, expected_run_id=s.run,
            entry_status="completed", claimed_readback="fake")
        self.assertTrue(result.unresolved)
        self.assertFalse(result.readback_matches_host_output)

    def test_oracle_mismatch_type(self):
        self.assertEqual(independent_verdict(CRITERION.replace(":2}", ":true}"), self.a, self.b), "FAIL")

    def test_wrong_path(self):
        self.assertEqual(independent_verdict(CRITERION.replace(PATH, "/fixture/other.json"), self.a, self.b), "FAIL")

    def test_hash_oracle(self):
        observation = verify_observation(*self.a)
        criterion = json.dumps({"type":"file_readback","path":PATH,"sha256":observation.sha256})
        self.assertEqual(independent_verdict(criterion, self.a, self.b), "PASS")
        self.assertEqual(independent_verdict(criterion.replace(observation.sha256, "0"*64), self.a, self.b), "FAIL")

    def test_duplicate_keys_and_ambiguous_prose(self):
        self.assertIsNone(parse_artifact_criterion(CRITERION.replace('"equals":2', '"equals":2,"equals":3'), fixture_path))
        self.assertEqual(independent_verdict("looks good", self.a, self.b), "UNVERIFIABLE")

    def test_duplicate_observed_json_keys(self):
        scopes = []
        for s, _, _, k in (self.a, self.b):
            r, c = fixture_record(s, PATH, '{"count":2,"count":3}', k)
            scopes.append((s, r, c, k))
        self.assertEqual(independent_verdict(CRITERION, *scopes), "FAIL")

    def test_terminal_criterion_parser_is_not_execution(self):
        self.assertIsNotNone(parse_proof_criterion('The command `python -m unittest` in `/fixture/work` exits with code 0.', fixture_path))
        self.assertIsNone(parse_proof_criterion('The command `python -m unittest; echo ok` in `/fixture/work` exits with code 0.', fixture_path))


if __name__ == "__main__":
    unittest.main()
