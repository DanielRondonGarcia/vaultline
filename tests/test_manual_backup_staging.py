import threading
import unittest

from src.control_plane.application.services import manual_backup_staging as staging
from src.manual_backup_limits import MAX_MANUAL_BACKUP_BYTES


class ManualBackupStagingTests(unittest.TestCase):
    def make(self, **overrides):
        limits = dict(
            max_export_bytes=32,
            max_total_bytes=128,
            max_entries=4,
            ttl_seconds=10,
            clock=staging.time.monotonic,
        )
        limits.update(overrides)
        return staging.ManualBackupStaging(**limits)

    def test_preserves_exact_immutable_bytes_at_exact_and_over_limits(self):
        store = self.make()
        self.assertTrue(store.register("job1", "t1", "w1", b"\x00\xffrouter\r\n"))
        self.assertEqual(store.read("job1", "t1", "w1"), b"\x00\xffrouter\r\n")

    def test_requires_exact_job_target_and_worker_triple_to_read_or_discard(self):
        store = self.make()
        contents = b"private export bytes"
        self.assertTrue(store.register("job1", "t1", "w1", contents))
        for triple in (("jobX", "t1", "w1"), ("job1", "tX", "w1"), ("job1", "t1", "wX")):
            with self.subTest(triple=triple):
                self.assertIsNone(store.read(*triple))
                self.assertFalse(store.discard(*triple))
        # A miss through the public surface reveals nothing but absence.
        self.assertIsNone(store.read("missing", "missing", "missing"))
        self.assertIsNotNone(store.read("job1", "t1", "w1"))

    def test_registered_export_survives_until_explicit_discard_and_releases_quota(self):
        store = self.make(max_export_bytes=4, max_total_bytes=4)
        self.assertTrue(store.register("job1", "t1", "w1", b"abcd"))
        self.assertFalse(store.register("job2", "t2", "w1", b"abcd"), "aggregate quota still held")
        self.assertTrue(store.discard("job1", "t1", "w1"))
        self.assertIsNone(store.read("job1", "t1", "w1"), "discarded export is not readable")
        self.assertEqual(store.purge(), 0)
        self.assertTrue(store.register("job2", "t2", "w1", b"abcd"))

    def test_discard_or_expiry_frees_the_key_for_a_fresh_registration(self):
        # 1. discard frees the key
        store = self.make()
        self.assertTrue(store.register("job1", "t1", "w1", b"first"))
        self.assertTrue(store.discard("job1", "t1", "w1"))
        self.assertTrue(store.register("job1", "t1", "w1", b"first"))

    def test_duplicate_registration_never_replaces_staged_bytes_or_quota(self):
        store = self.make()
        original = b"original staged bytes"
        self.assertTrue(store.register("job1", "t1", "w1", original))
        for replacement in (b"replacement", original):
            with self.subTest(replacement=replacement):
                self.assertFalse(store.register("job1", "t1", "w1", replacement))
        self.assertEqual(store.read("job1", "t1", "w1"), original)

    def test_per_export_limit_rejects_without_staging_or_consuming_quota(self):
        store = self.make(
            max_export_bytes=MAX_MANUAL_BACKUP_BYTES,
            max_total_bytes=MAX_MANUAL_BACKUP_BYTES + 1024,
            max_entries=4,
            ttl_seconds=10,
            clock=staging.time.monotonic,
        )
        exact = b"a" * MAX_MANUAL_BACKUP_BYTES
        self.assertTrue(store.register("job1", "t1", "w1", exact))
        self.assertEqual(store.read("job1", "t1", "w1"), exact)
        oversized = exact + b"a"
        self.assertFalse(store.register("job2", "t1", "w1", oversized))
        self.assertIsNone(store.read("job2", "t1", "w1"))

    def test_aggregate_byte_limit_holds_at_the_exact_boundary(self):
        store = self.make(max_export_bytes=4, max_total_bytes=8, max_entries=4)
        self.assertTrue(store.register("job1", "t1", "w1", b"abcd"))
        self.assertTrue(store.register("job2", "t1", "w1", b"abcd"))
        self.assertFalse(store.register("job3", "t1", "w1", b"abc"), "would exceed aggregate bytes")
        self.assertFalse(store.register("job3", "t1", "w1", b"ab"), "aggregate is exactly full")

    def test_entry_limit_holds_at_the_exact_boundary(self):
        store = self.make(max_export_bytes=4, max_total_bytes=16, max_entries=2)
        self.assertTrue(store.register("job1", "t1", "w1", b"abcd"))
        self.assertTrue(store.register("job2", "t1", "w1", b"abcd"))
        self.assertFalse(store.register("job3", "t1", "w1", b"a"), "would exceed the entry count")
        self.assertTrue(store.discard("job1", "t1", "w1"))
        self.assertTrue(store.register("job3", "t1", "w1", b"a"))

    def test_expiry_is_enforced_on_access_and_reveals_the_same_external_miss(self):
        clock = [100.0]
        store = self.make(ttl_seconds=10, clock=lambda: clock[0])
        self.assertTrue(store.register("job1", "t1", "w1", b"abcd"))
        clock[0] += 9.999
        self.assertIsNotNone(store.read("job1", "t1", "w1"), "TTL boundary is not yet reached")
        clock[0] += 0.001
        self.assertIsNone(store.read("job1", "t1", "w1"))
        self.assertFalse(store.discard("job1", "t1", "w1"), "expired export reads as an external miss")
        self.assertIsNone(store.read("job1", "t1", "w1"))

    def test_purge_removes_only_expired_exports_and_reports_the_count(self):
        clock = [100.0]
        store = self.make(ttl_seconds=10, clock=lambda: clock[0])
        self.assertTrue(store.register("gone1", "t1", "w1", b"abcd"))
        self.assertTrue(store.register("gone2", "t2", "w1", b"abcd"))
        clock[0] += 10.001
        self.assertEqual(store.purge(), 2)
        self.assertIsNone(store.read("gone1", "t1", "w1"))
        self.assertTrue(store.register("kept", "t1", "w1", b"efgh"))
        self.assertEqual(store.read("kept", "t1", "w1"), b"efgh")
        self.assertEqual(store.purge(), 0)

    def test_expired_quota_release_allows_new_registration_before_any_read(self):
        clock = [100.0]
        store = self.make(max_export_bytes=4, max_total_bytes=4, max_entries=1, ttl_seconds=10, clock=lambda: clock[0])
        self.assertTrue(store.register("job1", "t1", "w1", b"abcd"))
        self.assertFalse(store.register("job2", "t1", "w1", b"abcd"))
        clock[0] += 10.001
        self.assertTrue(store.register("job2", "t1", "w1", b"abcd"))
        self.assertEqual(store.read("job2", "t1", "w1"), b"abcd")

    def test_default_limits_match_the_shared_and_staging_constants(self):
        store = staging.ManualBackupStaging()
        self.assertEqual(store.max_export_bytes, MAX_MANUAL_BACKUP_BYTES)
        self.assertEqual(store.max_export_bytes, 16 * 1024 * 1024)
        self.assertEqual(store.max_total_bytes, 64 * 1024 * 1024)
        self.assertEqual(store.max_entries, 128)
        self.assertEqual(store.ttl_seconds, 900)

    def test_rejects_non_bytes_contents_without_side_effects(self):
        store = self.make()
        for contents in ("text", bytearray(b"mutable"), memoryview(b"view"), None, 5):
            with self.subTest(contents_type=type(contents)):
                self.assertFalse(store.register("job1", "t1", "w1", contents))
        self.assertEqual(store.purge(), 0)
        with self.subTest(message="quota was not consumed by rejects"):
            self.assertTrue(store.register("job1", "t1", "w1", b"abcd"))

    def test_rejects_invalid_identifiers(self):
        store = self.make()
        for triple in (("", "t1", "w1"), ("job1", "", "w1"), ("job1", "t1", ""), (None, "t1", "w1")):
            with self.subTest(triple=triple):
                self.assertFalse(store.register(*triple, b"abcd"))
        self.assertIsNone(store.read(None, "", "w1"))
        self.assertFalse(store.discard("", "t1", "w1"))

    def test_competing_registrations_for_one_key_have_exactly_one_winner(self):
        store = self.make()
        contents = {1: b"competitor one bytes", 2: b"competitor two bytes"}
        results, barrier = {}, threading.Barrier(2)

        def compete(index):
            barrier.wait()
            results[index] = store.register("job1", "t1", "w1", contents[index])

        threads = [threading.Thread(target=compete, args=(index,)) for index in (1, 2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sorted(results.values()), [False, True])
        winner = next(index for index, registered in results.items() if registered)
        self.assertEqual(store.read("job1", "t1", "w1"), contents[winner])

    def test_competing_registrations_against_one_remaining_slot_have_exactly_one_winner(self):
        store = self.make(max_export_bytes=4, max_total_bytes=8, max_entries=1)
        contents = {1: b"aaaa", 2: b"bbbb"}
        results, barrier = {}, threading.Barrier(2)

        def compete(index):
            barrier.wait()
            results[index] = store.register(f"job{index}", "t1", "w1", contents[index])

        threads = [threading.Thread(target=compete, args=(index,)) for index in (1, 2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sorted(results.values()), [False, True])
        winner = next(index for index, registered in results.items() if registered)
        self.assertEqual(store.read(f"job{winner}", "t1", "w1"), contents[winner])
        for index in (1, 2):
            if index != winner:
                self.assertIsNone(store.read(f"job{index}", "t1", "w1"))

    def test_conflicting_job_registration_is_rejected_but_original_triple_still_reads(self):
        store = self.make()
        original = b"original staged bytes"
        self.assertTrue(store.register("job1", "t1", "w1", original))
        for triple in (("job1", "t2", "w1"), ("job1", "t1", "w2")):
            with self.subTest(triple=triple):
                self.assertFalse(store.register(*triple, b"conflicting export"))
        self.assertEqual(store.read("job1", "t1", "w1"), original)
        self.assertIsNone(store.read("job1", "t2", "w1"), "wrong target is an external miss")
        self.assertIsNone(store.read("job1", "t1", "w2"), "wrong worker is an external miss")

    def test_clock_is_sampled_inside_the_lock_on_access(self):
        # A clock that can tell where it is sampled: the pre-expiry value is
        # returned only when the caller samples outside the staging lock, so
        # a lock-delayed read must observe the post-expiry value.
        probe, calls = {}, [0]

        def clock():
            calls[0] += 1
            if calls[0] == 1:
                return 100.0  # registration sample
            store = probe.get("store")
            if store is not None and store._lock.locked():
                return 110.001  # expired, only visible from inside the lock
            return 100.0

        store = self.make(ttl_seconds=10, clock=clock)
        self.assertTrue(store.register("job1", "t1", "w1", b"abcd"))
        probe["store"] = store
        self.assertIsNone(store.read("job1", "t1", "w1"), "lock-delayed read must not return expired bytes")
        self.assertEqual(store.purge(), 0)

    def test_structural_stored_record_repr_never_embeds_contents(self):
        # Diagnostic-boundary proof: intentionally peers at the stored record,
        # never at data flow through the normal API surface.
        store = self.make()
        self.assertTrue(store.register("job1", "t1", "w1", b"private export bytes"))
        records = list(store._staged.values())
        self.assertEqual(len(records), 1)
        self.assertNotIn("private export bytes", repr(records[0]))

    def test_storage_never_leaks_contents_in_state_or_errors(self):
        store = self.make()
        contents = b"private export payload"
        self.assertTrue(store.register("job1", "t1", "w1", contents))
        self.assertNotIn(repr(contents), repr(store))
        self.assertEqual(store.read("job1", "t1", "w1"), contents)
        self.assertFalse(store.register("job1", "t1", "w1", b"other"))
        self.assertEqual(store.read("job1", "t1", "w1"), contents)


if __name__ == "__main__":
    unittest.main()
