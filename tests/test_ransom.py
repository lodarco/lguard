import os
import unittest

import util
from lguard import ransom
from lguard.index import FileRow
from lguard.ransom import RansomDetector


class Shield(unittest.TestCase):
    def setUp(self):
        self.top, self.cfg, self.idx = util.sandbox()
        self.cfg.ransom_stop_process = "never"
        self.home = os.path.join(self.top, "home")
        self.det = RansomDetector(self.cfg, self.idx, log=lambda m: None)
        self.alarms = []
        self.det.on_alarm = self.alarms.append

    def tearDown(self):
        self.idx.close()

    def known(self, path):
        """Put a file into the inventory as if it had been scanned."""
        self.idx.put(FileRow(path, 1, 2, 3, 4, 5, "d" * 64, "zip", 0, "clean", None, 1, 1.0))

    def test_documents_turning_into_noise(self):
        for i in range(self.cfg.ransom_suspect_files):
            p = util.write(os.path.join(self.home, f"report{i}.docx"), os.urandom(8192))
            self.det.feed(p, "/tmp/x/evil", 4242)
        self.assertEqual(len(self.alarms), 1)

    def test_ordinary_work_raises_nothing(self):
        for i in range(400):                      # unpacking, building: many files, ordinary content
            p = util.write(os.path.join(self.home, "src", f"f{i}.c"), b"int main(void) { return 0; }\n" * 200)
            self.known(p)
            self.det.feed(p, "/usr/bin/tar", 99)
        for i in range(100):                      # deleting photos is not an attack
            self.det.feed(os.path.join(self.home, f"p{i}.jpg"), "/usr/bin/rm", 98, "delete")
        self.assertEqual(self.alarms, [])

    def test_a_flatpak_app_in_its_own_folder(self):
        app = "org.example.Launcher"
        own = os.path.join(self.home, ".var/app", app, "config")
        def rewrite(folder, who, first):
            for i in range(self.cfg.ransom_rewrite_files + 20):
                p = util.write(os.path.join(folder, f"part{i}.bin"), os.urandom(4096))
                self.known(p)
                self.det.feed(p, "/usr/bin/python3.13", first + i, "write", who)
        rewrite(own, app, 5000)
        for i in range(self.cfg.ransom_combo_files + 5):            # clearing it is its own business too
            p = os.path.join(own, f"old{i}.png")
            self.known(p)
            self.det.feed(p, "/usr/bin/python3.13", 5000, "delete", app)
        self.assertEqual(self.alarms, [])
        rewrite(os.path.join(self.home, "Documents"), app, 6000)     # outside its folder nothing is excused
        self.assertEqual(len(self.alarms), 1)

    def test_another_programs_folder_is_not_its_own(self):
        other = os.path.join(self.home, ".var/app/org.example.Mail/data")
        for i in range(self.cfg.ransom_rewrite_files):
            p = util.write(os.path.join(other, f"m{i}.bin"), os.urandom(4096))
            self.known(p)
            self.det.feed(p, "/usr/bin/python3.13", 5000 + i, "write", "org.example.Launcher")
        self.assertEqual(len(self.alarms), 1)

    def test_documents_encrypted_inside_the_own_folder_still_count(self):
        app = "org.example.Notes"
        for i in range(self.cfg.ransom_suspect_files):
            p = util.write(os.path.join(self.home, ".var/app", app, "data", f"n{i}.docx"), os.urandom(8192))
            self.det.feed(p, "/app/bin/notes", 5000, "write", app)
        self.assertEqual(len(self.alarms), 1)

    def test_compressed_copies_in_a_build_folder(self):
        target = os.path.join(self.home, "src/tool/target")
        util.write(os.path.join(target, "CACHEDIR.TAG"), ransom.CACHE_TAG + b"\n# made by a build tool\n")
        def build(known):
            for i in range(self.cfg.ransom_suspect_files + 5):
                p = util.write(os.path.join(target, "release/build/out", f"{i:064x}.txt"), os.urandom(8192))
                if known:
                    self.known(p)
                self.det.feed(p, "/home/u/.toolchain/bin/compiler", 800)
        build(known=False)
        self.assertEqual(self.alarms, [])
        build(known=True)                                            # files that were there, turned into noise
        self.assertEqual(len(self.alarms), 1)

    def test_a_cache_tag_does_not_open_the_home_folder(self):
        util.write(os.path.join(self.home, "CACHEDIR.TAG"), ransom.CACHE_TAG)
        util.write(os.path.join(self.home, "Documents", "CACHEDIR.TAG"), b"just a file with that name")
        for i in range(self.cfg.ransom_suspect_files):
            p = util.write(os.path.join(self.home, ["Documents", "Pictures"][i % 2], f"r{i}.docx"), os.urandom(8192))
            self.det.feed(p, "/tmp/x/evil", 4242)
        self.assertEqual(len(self.alarms), 1)

    def test_a_cache_tag_does_not_hide_encrypt_and_delete(self):
        docs = os.path.join(self.home, "Documents")
        util.write(os.path.join(docs, "CACHEDIR.TAG"), ransom.CACHE_TAG)
        for i in range(self.cfg.ransom_combo_files):
            orig = os.path.join(docs, f"photo{i}.jpg")
            self.known(orig)
            self.det.feed(util.write(orig + ".locked", os.urandom(8192)), "/tmp/x/evil", 77)
            self.det.feed(orig, "/tmp/x/evil", 77, "delete")
        self.assertEqual(len(self.alarms), 1)

    def test_encrypt_to_new_name_and_delete_the_original(self):
        n = self.cfg.ransom_combo_files
        for i in range(n):
            orig = os.path.join(self.home, f"photo{i}.jpg")
            self.known(orig)
            new = util.write(os.path.join(self.home, f"{i:08x}.lockbit"), os.urandom(8192))
            self.det.feed(new, "/home/u/.local/x", 77)
            self.det.feed(orig, "/home/u/.local/x", 77, "delete")
        self.assertEqual(len(self.alarms), 1)

    def test_a_program_named_like_a_trusted_one_is_not_trusted(self):
        self.assertTrue(self.det._ignored("/usr/bin/rsync"))
        self.assertFalse(self.det._ignored("/tmp/.x/rsync"))
        self.assertFalse(self.det._ignored("/dev/shm/ffmpeg-helper"))
        self.assertFalse(self.det._ignored("/usr/bin/rsync (deleted)"))

    def test_stop_policy(self):
        self.assertTrue(ransom.is_system_program("/usr/bin/tar"))
        self.assertFalse(ransom.is_system_program("/home/u/Downloads/tool"))
        self.cfg.ransom_stop_process = "untrusted"
        self.det.pids["/usr/bin/tar"].add(os.getpid())
        self.assertEqual(self.det._stop("/usr/bin/tar"), [])          # a system tool is never suspended
        self.assertEqual(self.det._stop("/no/such/program"), [])      # nor a pid that is something else now

    def test_alarm_repeats_if_the_user_unfroze_and_it_goes_on(self):
        self.cfg.freeze_commands = ["true"]
        self.cfg.unfreeze_commands = ["true"]
        self.det._alarm("first {frozen}", "/tmp/evil")
        self.det._alarm("again while frozen {frozen}", "/tmp/evil")
        self.assertEqual(len(self.alarms), 1)
        from lguard.freeze import unfreeze
        unfreeze(self.cfg, self.idx, log=lambda m: None)
        self.det._alarm("still going {frozen}", "/tmp/evil")
        self.assertEqual(len(self.alarms), 2)


if __name__ == "__main__":
    unittest.main()
