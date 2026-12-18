"""A rollguard.json that cannot be used stops the run with one clear line and exit code 2, never a traceback.

The file comes with the scanned repository, so it is hostile input."""
import contextlib
import io
import json
import random
import tempfile
import time
import unittest
from pathlib import Path

from rollguard import cli, config, gha, versions

DEEP = 200_000


def one_key(path: str, value) -> dict:
    for k in reversed(path.split(".")):
        value = {k: value}
    return value


class Base(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name) / "project"
        self.root.mkdir()
        self.file = self.root / "rollguard.json"

    def scan(self, *extra) -> tuple[int, str]:
        """The exit code and stderr of a scan of the project. An exception that gets out fails the test."""
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(["scan", str(self.root), "--offline", "--no-syft", "--no-images",
                             "--cache", str(self.root.parent / "cache"), *extra])
        return code, err.getvalue()

    def refused(self, data, says: str) -> None:
        self.file.write_bytes(data if isinstance(data, bytes) else json.dumps(data).encode())
        for how, extra in (("found in the project", []), ("--config", ["--config", str(self.file)])):
            with self.subTest(how, data=data[:40] if isinstance(data, bytes) else str(data)[:80]):
                code, err = self.scan(*extra)
                self.assertEqual(code, 2)
                self.assertIn(says, err)
                self.assertTrue(err.startswith("rollguard: error: ") and err.count("\n") == 1 and
                                err[:-1].isprintable() and len(err) < 600, err[:700])


class TheFile(Base):
    def test_not_json(self):
        # proves: text that is not JSON is named as such, with the place
        for data in (b"", b"   \n", b"not json", b'{"name": "a"', b'{"name": "a"} {}', b"\0\0", b"../../etc/passwd"):
            self.refused(data, "not valid JSON: ")

    def test_not_utf8(self):
        # proves: bytes that are not UTF-8 are refused, not guessed at
        for data in (b'{"name": "\xff\xfe"}', '{"name": "a"}'.encode("utf-16"), b'{"name": "\xed\xa0\x80"}'):
            self.refused(data, "not UTF-8 text (byte ")

    def test_nested_too_deeply(self):
        # proves: RecursionError, which is not a ValueError, is caught too
        self.refused(b"[" * DEEP + b"]" * DEEP, "nested too deeply")
        self.refused(b'{"a":' * DEEP + b"1" + b"}" * DEEP, "")

    def test_not_an_object(self):
        # proves: valid JSON of another shape is refused
        for data, what in ((b"[]", "a list"), (b"null", "null"), (b"3", "3"), (b'"x"', '"x"'), (b"true", "true")):
            self.refused(data, f"must hold a JSON object, not {what}")

    def test_an_integer_of_thousands_of_digits(self):
        # proves: refused by the parser where Python limits the digits, by the range check where it does not
        self.refused(b'{"test_timeout": ' + b"9" * 5000 + b"}", "number")

    def test_too_large(self):
        # proves: a huge file is refused quickly and without parsing it
        t0 = time.perf_counter()
        self.refused(b'{"ignore": [' + b'"a",' * 5_000_000 + b'"a"]}', "larger than 1 MB")
        self.assertLess(time.perf_counter() - t0, 10)

    def test_not_a_file(self):
        # proves: a directory of that name, and a --config path that does not exist, are errors and not the defaults
        self.file.mkdir()
        code, err = self.scan()
        self.assertEqual(code, 2)
        self.assertIn("not a file", err)
        code, err = self.scan("--config", str(self.root / "missing.json"))
        self.assertEqual(code, 2)
        self.assertIn("missing.json: not a file", err)

    def test_a_byte_order_mark_is_fine(self):
        # proves: the file PowerShell writes with -Encoding UTF8 is read
        self.file.write_bytes(b'\xef\xbb\xbf{"name": "marked"}')
        self.assertEqual(config.load(self.root)["name"], "marked")

    def test_the_old_file_name_is_checked_too(self):
        (self.root / "suture.json").write_bytes(b"[]")
        code, err = self.scan()
        self.assertEqual(code, 2)
        self.assertIn("must hold a JSON object", err)


class TheValues(Base):
    WRONG = {
        "name": [3, [], {}, "a\nb", "a\x1b[31m", "a\u202eb", "x" * 201],
        "internet_facing": ["yes", 1, []],
        "scan": [[], "x", 3, False], "scan.include": ["examples", {}, [3], [None], ["a\0"]], "scan.default_excludes": [0, "no"],
        "test_command": ["npm test", {}, 3, ["npm", 3], [["npm"]], ["a\0b"], ["\ud800"]],
        "behaviour_command": ["x", [1]],
        "test_timeout": [-1, "1800", True, 1e300, float("nan"), float("inf"), 10 ** 30, []],
        "install": ["false", 0, []],
        "install_requirements": ["requirements.txt", [1], {}],
        "smoke": [[], True], "smoke.enabled": ["yes", 1, []],
        "smoke.dockerfile": ["", "/etc/Dockerfile", "../Dockerfile", "a/../../b", "C:\\Dockerfile", "..\\x", 3],
        "smoke.port": [0, 65536, "8080", 80.5, "8080:80", True],
        "smoke.path": ["@evil.example/", "health", "/a b", "/a\r\nX: y", "", 3],
        "smoke.expect_status": [99, 600, "200"], "smoke.timeout": [-1, "60", []],
        "retry": [[], 3], "retry.split": ["no"], "retry.max_attempts": [-1, 1.5, "8"], "retry.max_seconds": ["1", -1],
        "subprojects": [[], "web"], "subprojects.web": [[], "x", 3],
        "subprojects.web.test_command": ["npm test", [1]], "subprojects.web.install": ["no"],
        "constraints": [[], "<3"], "constraints.requests": [3, [], "~=1", "<3\0", ">=2.26,~=1", "~=1.2||x", ">=2.26,<" + "9" * 5000,
                                                              "<2 || ^" + "9" * 5000, ">=2.26" + ",<99" * 225_000],
        "policy": [[], "x", 3], "policy.allow_major": ["false", 1, {}], "policy.co_upgrade_max": ["4", -1, 1.5, True],
        "ignore": ["CVE-2024-1", [1], {}, [None]],
    }

    def test_a_wrong_type_or_range_names_the_setting(self):
        # proves: every documented setting is checked, one level down as well
        for path, values in self.WRONG.items():
            for v in values:
                with self.subTest(path=path, value=str(v)[:40]):
                    self.file.write_text(json.dumps(one_key(path, v)), encoding="utf-8")
                    with self.assertRaises(config.ConfigError) as e:
                        config.load(self.root)
                    self.assertRegex(str(e.exception), path.split(".")[0] + r"\S* must be ")
        for path, v in (("policy", []), ("policy.allow_major", "no"), ("smoke.path", "@evil.example/")):
            self.refused(one_key(path, v), path + " must be ")

    def test_every_setting_has_a_wrong_value_above(self):
        # proves: a setting added later without a check or a test fails here
        def leaves(d, at=""):
            for k, v in d.items():
                yield at + k
                if isinstance(v, dict):
                    yield from leaves(v, at + k + ".")
        bools = [p for p in leaves(config.DEFAULTS) if p not in self.WRONG]
        for path in bools:
            with self.subTest(path), self.assertRaises(config.ConfigError):
                self.file.write_text(json.dumps(one_key(path, 3)), encoding="utf-8")
                config.load(self.root)

    def test_null_keeps_the_default(self):
        self.file.write_text(json.dumps({**dict.fromkeys(config.DEFAULTS), "policy": dict.fromkeys(config.DEFAULTS["policy"])}),
                             encoding="utf-8")
        self.assertEqual(config.load(self.root), {**config.DEFAULTS, "name": self.root.name})

    def test_good_files_still_load(self):
        # proves: the shipped examples and a full file keep their values
        for p in Path(__file__).parent.parent.glob("examples/*/rollguard.json"):
            want, got = json.loads(p.read_text(encoding="utf-8")), config.load(p.parent)
            for k, v in want.items():
                self.assertEqual({**got[k], **v} if isinstance(v, dict) else v, got[k], (str(p), k))
        full = {"test_command": ["bash", "-c", "set -eu;\npytest"], "constraints": {"requests": "<3,>=2", "lodash": "^4.17 || 5.x", "x": ""},
                "subprojects": {"web": {"test_command": ["{npm}", "test"], "install": False}}, "test_timeout": 90.5,
                "smoke": {"enabled": False, "dockerfile": "docker/Dockerfile", "path": "/health?x=1"}}
        self.file.write_text(json.dumps(full), encoding="utf-8")
        got = config.load(self.root)
        for k, v in full.items():
            self.assertEqual({**got[k], **v} if isinstance(v, dict) else v, got[k])

    def test_random_files_load_or_are_refused(self):
        # proves: over 4,000 random files, load gives settings of the documented types or ConfigError, nothing else;
        # a file it accepts survives a scan
        rnd = random.Random(20261217)
        atoms = [None, True, False, 0, -1, 8, 1.5, 10 ** 40, float("nan"), "", "auto", "x", "/", "~=1", "\0", "\ud800", "\u202e",
                 "a\nb", [], ["x"], ["\0"], [[]], {}, {"web": None}, {"web": {"install": 1}}, {"web": {"test_command": ["x"]}}]
        good = {bool: [True, False], int: [8, 200], str: ["/x", "auto"], list: [[], ["x"]], dict: [{}], type(None): [None, ["x"]]}
        loaded = 0
        for _ in range(4000):
            data = {}
            for k in rnd.sample(list(config.DEFAULTS), 3):
                d = config.DEFAULTS[k]
                pick = lambda v: rnd.choice(good[type(v)] if rnd.random() < .7 else atoms)
                data[k] = {s: pick(d[s]) for s in rnd.sample(list(d), 1)} if d and isinstance(d, dict) else pick(d)
            try:                     # in memory: opening thousands of new files takes over a minute on Windows
                cfg = config._merge(config.DEFAULTS, json.loads(json.dumps(data)))
            except config.ConfigError as e:
                self.assertTrue(str(e).isprintable(), data)
                continue
            loaded += 1
            for k, d in config.DEFAULTS.items():
                if d is not None:
                    self.assertTrue(isinstance(cfg[k], (int, float)) if k == "test_timeout" else type(cfg[k]) is type(d), (k, data))
            if loaded % 100 == 0:
                self.file.write_text(json.dumps(data), encoding="utf-8")
                self.assertEqual(self.scan()[0], 0, data)
        self.assertGreater(loaded, 1000)


class Constraints(Base):
    def test_an_accepted_specifier_never_fails_later(self):
        # proves: what load accepts can be held against any version when planning, wherever the odd part stands
        rnd, accepted = random.Random(50), 0
        bits = ["~=1", "~=1.2", ">=2.26", "<3", "==1.*", "^4", "~1", "x", "*", "1 - 2", ",", "||", " ", "-", "latest", "!=", "v", "9" * 40]
        for _ in range(20_000):
            spec = "".join(rnd.choice(bits) for _ in range(rnd.randint(1, 6)))
            try:
                config._constraints({"p": spec}, "constraints")
            except config.ConfigError:
                continue
            accepted += 1
            for v in ("0.0.1", "1.0.0", "1.2.3", "2.27.1", "4.17.21", "99", "1.0rc1", "2.0.0-beta.1", "odd"):
                versions.pep440_satisfies(v, spec)
                versions.npm_satisfies(v, spec)
        self.assertGreater(accepted, 5000)

    def test_plan_stops_on_one_line(self):
        # proves: the file from the review ended `plan` in a traceback; now it names the setting
        self.file.write_text('{"constraints": {"requests": ">=2.26,~=1"}}', encoding="utf-8")
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(["plan", str(self.root), "--offline", "--no-syft"])
        self.assertEqual((code, err.getvalue().count("\n")), (2, 1))
        self.assertIn("constraints", err.getvalue())


    def test_a_range_no_settings_file_wrote_cannot_stop_the_plan(self):
        # proves: `~=3` in a pyproject or in a package's own metadata is passed over; a valid clause next to it still counts
        self.assertTrue(versions.pep440_satisfies("3.1", "~=3"))
        self.assertFalse(versions.pep440_satisfies("3.1", "~=3,<3"))
        self.assertTrue(versions.pep440_satisfies("3.1", "~=3.0"))
        self.assertFalse(versions.pep440_satisfies("4.0", "~=3.0"))


class TheAction(Base):
    def test_the_action_reports_the_setting(self):
        # proves: the GitHub Action carries the reason into its result, so the error line names it
        self.file.write_text('{"policy": []}', encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            r = gha.run_one("scan", str(self.root), self.root.parent / "out", ["--offline", "--no-syft"])
        self.assertEqual(r["exit"], 3)
        self.assertIn("policy must be an object, not a list", r["error"])


if __name__ == "__main__":
    unittest.main()
