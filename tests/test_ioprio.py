import os
import subprocess
import threading
import unittest

import util
from lguard import cli, ioprio
from lguard.scanner import Scanner

IDLE = ioprio.value(ioprio.IDLE)
KNOWN = ioprio.get() is not None           # the kernel call exists here


@unittest.skipUnless(KNOWN, "no disk priority call on this kernel")
class DiskPriority(unittest.TestCase):
    def test_calm_holds_only_inside_the_block(self):
        before = ioprio.get()
        with ioprio.calm() as changed:
            self.assertTrue(changed)
            self.assertEqual(ioprio.get(), IDLE)
        self.assertEqual(ioprio.get(), before)

    def test_a_thread_already_at_the_idle_class_is_left_as_it_is(self):
        # the idle class as another tool sets it carries a level too
        before = ioprio.get()
        try:
            self.assertTrue(ioprio.put((ioprio.IDLE << 13) | 7))
            with ioprio.calm() as changed:
                self.assertFalse(changed)
                self.assertEqual(ioprio.get(), (ioprio.IDLE << 13) | 7)
            self.assertEqual(ioprio.get(), (ioprio.IDLE << 13) | 7)
        finally:
            ioprio.put(before)

    def test_calm_gives_the_old_priority_back_after_an_error(self):
        before = ioprio.get()
        with self.assertRaises(RuntimeError):
            with ioprio.calm():
                raise RuntimeError("read failed")
        self.assertEqual(ioprio.get(), before)

    def test_calm_changes_one_thread_only(self):
        seen = {}
        inside, done = threading.Event(), threading.Event()

        def quiet():
            with ioprio.calm():
                seen["quiet"] = ioprio.get()
                inside.set()
                done.wait(5)
        th = threading.Thread(target=quiet)
        th.start()
        inside.wait(5)
        seen["other"] = ioprio.get()
        done.set()
        th.join()
        self.assertEqual(seen["quiet"], IDLE)
        self.assertNotEqual(seen["other"], IDLE)

    def test_another_program_is_lifted_and_put_back(self):
        # stands in for the engine: started at the idle class, as its service is
        p = subprocess.Popen(["sleep", "30"])
        try:
            self.assertTrue(ioprio.put(IDLE, p.pid))
            before = ioprio.lift(p.pid)
            self.assertEqual(before, {p.pid: IDLE})
            self.assertEqual(ioprio.get(p.pid), ioprio.value(ioprio.BEST_EFFORT))
            ioprio.settle(p.pid, before)
            self.assertEqual(ioprio.get(p.pid), IDLE)
        finally:
            p.kill()
            p.wait()

    def test_a_program_that_is_gone_is_not_an_error(self):
        p = subprocess.Popen(["true"])
        p.wait()
        self.assertEqual(ioprio.lift(p.pid), {})
        ioprio.settle(p.pid, {})


class BigFilesAreReadQuietly(unittest.TestCase):
    def setUp(self):
        self.top, self.cfg, self.idx = util.sandbox()
        self.cfg.calm_above = 1000
        self.sc = Scanner(self.cfg, self.idx, util.FakeClamd(), log=lambda m: None)
        self.home = os.path.join(self.top, "home")
        self.calls = []
        self._calm = ioprio.calm
        real = self._calm

        def counted():
            self.calls.append(1)
            return real()
        ioprio.calm = counted

    def tearDown(self):
        ioprio.calm = self._calm
        self.idx.close()

    def test_a_big_changed_file_is_read_at_the_idle_class(self):
        p = util.write(os.path.join(self.home, "big.bin"), b"x" * 5000)
        self.assertEqual(self.sc.scan(p, fresh=True).verdict, "clean")
        self.assertEqual(len(self.calls), 1)

    def test_a_small_file_keeps_the_ordinary_priority(self):
        p = util.write(os.path.join(self.home, "small.txt"), b"x" * 100)
        self.sc.scan(p, fresh=True)
        self.assertEqual(self.calls, [])

    def test_a_program_being_started_is_never_made_to_wait(self):
        p = util.write(os.path.join(self.home, "tool"), b"x" * 5000)
        self.sc.scan(p, started=True)
        self.assertEqual(self.calls, [])

    def test_the_first_full_scan_reads_everything_at_the_ordinary_priority(self):
        self.sc.eager = True
        p = util.write(os.path.join(self.home, "big.bin"), b"x" * 5000)
        self.sc.scan(p)
        self.assertEqual(self.calls, [])

    def test_zero_switches_it_off(self):
        self.cfg.calm_above = 0
        p = util.write(os.path.join(self.home, "big.bin"), b"x" * 5000)
        self.sc.scan(p)
        self.assertEqual(self.calls, [])

    def test_a_threat_in_a_big_file_is_still_caught(self):
        p = util.write(os.path.join(self.home, "big-threat.bin"), util.THREAT + b"x" * 5000)
        r = self.sc.scan(p, fresh=True)
        self.assertEqual((r.verdict, r.action), ("infected", "quarantined"))
        self.assertEqual(len(self.calls), 1)


class FirstScan(unittest.TestCase):
    def setUp(self):
        self.top, self.cfg, self.idx = util.sandbox()

    def tearDown(self):
        self.idx.close()

    def test_first_until_a_full_scan_has_finished(self):
        self.assertTrue(cli.is_first_scan(self.idx))
        self.idx.meta_set("last_priority_sweep", 1.0)      # the category folders alone do not count
        self.assertTrue(cli.is_first_scan(self.idx))
        self.idx.meta_set("last_sweep", 1.0)
        self.assertFalse(cli.is_first_scan(self.idx))

    def test_a_scan_of_the_category_folders_only_is_never_the_first_scan(self):
        self.assertFalse(cli.is_first_scan(self.idx, only_priority=True))


if __name__ == "__main__":
    unittest.main()
