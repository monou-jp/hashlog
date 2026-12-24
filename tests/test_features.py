"""1.1 で直した不具合と、追加した機能のテスト"""
import csv
import io
import json
import os
import sqlite3
import sys
import tempfile
import unittest
import warnings
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import hashlog as H  # noqa: E402

K = "0123456789abcdef0123"


class Base(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.d = Path(self.t.name)
        self.p = self.d / "a.db"
        self.l = H.HashLog(self.p, K)
        for i in range(5):
            self.l.write("u%d" % i, "閲覧", "患者 %05d" % i, ip="192.0.2.%d" % i)

    def tearDown(self):
        self.t.cleanup()

    def hack(self, sql, *args):
        c = sqlite3.connect(str(self.p))
        c.executescript("drop trigger if exists hashlog_no_update; drop trigger if exists hashlog_no_delete")
        c.execute(sql, args)
        c.commit()
        c.close()

    def go(self, *args):
        o, e = io.StringIO(), io.StringIO()
        with redirect_stdout(o), redirect_stderr(e):
            code = H.main([str(x) for x in args])
        return code, o.getvalue(), e.getvalue()


class Robustness(Base):
    def test_blob_hash_is_reported_not_crash(self):
        self.hack("update hashlog set hash=x'00' where id=2")
        n, bad = self.l.verify()
        self.assertEqual(n, 5)
        self.assertTrue(any("2 番" in b for b in bad))

    def test_integer_and_invalid_utf8(self):
        self.hack("update hashlog set actor=12345 where id=1")
        self.hack("update hashlog set target=cast(x'ff' as text) where id=3")
        bad = self.l.verify()[1]
        self.assertTrue(any("1 番" in b for b in bad))
        self.assertTrue(any("3 番" in b for b in bad))

    def test_broken_base_json(self):
        self.hack("insert into hashlog_meta values('base', 'not json')")
        self.assertIn("起点", self.l.verify()[1][0])

    def test_wrong_order_message(self):
        d = H.dt.date.today() + H.dt.timedelta(days=2)
        with mock.patch.object(H, "_now", return_value=(d + H.dt.timedelta(days=1)).isoformat() + "T00:00:00.000+09:00"):
            self.l.write("n", "新しい")
        self.l.archive(d.isoformat(), self.d / "old.db")
        self.hack("insert into hashlog values(3,'x','x','x','x','{}','','x','x')")
        self.assertTrue(any("並び" in b for b in self.l.verify()[1]))

    def test_stop_does_not_claim_tail_deleted(self):
        for _ in range(150):
            self.l.write("x", "y")
        a = self.l.checkpoint()
        self.hack("update hashlog set actor='z'")
        bad = self.l.verify([a[:2]])[1]
        self.assertIn("止めました", bad[-1])
        self.assertFalse(any("消されている" in b for b in bad))


class Security(Base):
    def test_csv_ip_and_tab_are_neutralized(self):
        self.l.write("u", "a", "\tcmd", ip='=HYPERLINK("http://x")')
        r = list(csv.reader(io.StringIO(H.to_csv(self.l.search(limit=1)))))[1]
        self.assertEqual(r[4], "'\tcmd")
        self.assertTrue(r[6].startswith("'="))

    def test_terminal_output_is_escaped(self):
        self.l.write("u", "a", "x\n[ OK ] 偽\x1b[2K‮")
        out = self.go("search", self.p, "--limit", "1", "--key-file", self.key())[1]
        self.assertNotIn("\x1b", out)
        self.assertNotIn("‮", out)
        self.assertEqual(out.count("\n"), 2)                   # 1件 + 件数の行
        self.assertIn("\\x0a[ OK ]", out)

    def test_con_must_be_same_file(self):
        con = sqlite3.connect(str(self.d / "other.db"))
        self.assertRaises(H.HashLogError, self.l.write, "a", "b", con=con)
        con.close()

    def test_readonly_does_not_modify(self):
        before = self.p.read_bytes()
        r = H.HashLog(self.p, K, readonly=True)
        self.assertEqual(r.verify(), (5, []))
        self.assertEqual(len(r.search()), 5)
        self.assertRaises(H.HashLogError, r.write, "a", "b")
        self.assertEqual(self.p.read_bytes(), before)

    def test_readonly_reports_missing_guards(self):
        self.hack("select 1")                                  # トリガーを外す
        self.assertFalse(H.HashLog(self.p, K, readonly=True).guarded)
        self.assertIn("トリガー", self.go("verify", self.p, "--key-file", self.key())[1])

    def test_memory_db_rejected(self):
        self.assertRaises(H.HashLogError, H.HashLog, ":memory:", K)

    def test_plain_mode_warns(self):
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter("always")
            H.HashLog(self.d / "plain.db")
        self.assertTrue(w)

    def key(self):
        k = self.d / "k"
        if not k.exists():
            k.write_text(K, encoding="utf-8")
        return k


class Features(Base):
    def test_key_file_and_bom(self):
        k = self.d / "bom.key"
        k.write_text("﻿" + K + "\r\n", encoding="utf-8")
        self.assertEqual(H.HashLog(self.p, key_file=k).verify(), (5, []))
        self.assertRaises(H.HashLogError, H.HashLog, self.p, K, key_file=k)

    def test_same_transaction_with_business_table(self):
        app = self.d / "app.db"
        log = H.HashLog(app, K)
        con = sqlite3.connect(str(app))
        con.execute("create table patients(id, name)")
        con.commit()
        con.execute("insert into patients values(1, 'a')")
        log.write("tanaka", "登録", "患者 1", con=con)
        con.commit()
        con.close()
        self.assertEqual(log.verify(), (1, []))

    def test_timezone(self):
        u = H.HashLog(self.d / "utc.db", K, tz="UTC")
        u.write("a", "b")
        self.assertTrue(u.search()[0]["at"].endswith("+00:00"))
        self.assertEqual(H.HashLog(self.d / "utc.db", K).tz, H.dt.timezone.utc)
        self.assertRaises(H.HashLogError, H.HashLog, self.d / "utc.db", K, tz="+09:00")
        self.assertTrue(self.l.search()[0]["at"].endswith("+09:00"))
        self.assertEqual(H.parse_tz("-05:30").utcoffset(None), H.dt.timedelta(hours=-5, minutes=-30))
        self.assertRaises(H.HashLogError, H.parse_tz, "Tokyo")

    def test_v1_log_without_tz_meta_is_jst(self):
        self.hack("delete from hashlog_meta where k='tz'")
        self.assertEqual(H.HashLog(self.p, K).tz, H.JST)

    def test_info(self):
        i = self.l.info()
        self.assertEqual((i["count"], i["first_id"], i["last_id"], i["mode"], i["tz"]), (5, 1, 5, "hmac", "+09:00"))
        code, out, _ = self.go("info", self.p, "--key-file", self.key())
        self.assertEqual(code, 0)
        self.assertIn("5 件", out)

    def test_iter_rows_and_jsonl(self):
        self.l.write("u", "a", 画面="詳細")
        rows = list(self.l.iter_rows())
        self.assertEqual([r["id"] for r in rows], [1, 2, 3, 4, 5, 6])
        f = io.StringIO()
        self.assertEqual(H.write_jsonl(rows, f), 6)
        last = json.loads(f.getvalue().splitlines()[-1])
        self.assertEqual(last["detail"], {"画面": "詳細"})

    def test_text_search_includes_ip(self):
        self.assertEqual(len(self.l.search(text="192.0.2.3")), 1)

    def test_cli_add_with_ip_and_detail(self):
        code = self.go("add", self.p, "sato", "印刷", "帳票", "--ip", "198.51.100.1", "--detail", "部数=2", "--detail", "理由=監査", "--key-file", self.key())[0]
        self.assertEqual(code, 0)
        r = self.l.search(limit=1)[0]
        self.assertEqual(r["ip"], "198.51.100.1")
        self.assertEqual(json.loads(r["detail"]), {"部数": "2", "理由": "監査"})
        self.assertEqual(self.go("add", self.p, "a", "b", "--detail", "nokey", "--key-file", self.key())[0], 1)

    def test_cli_export_formats(self):
        out = self.d / "o.jsonl"
        self.assertEqual(self.go("export", self.p, "--key-file", self.key(), "-o", out, "--format", "jsonl")[0], 0)
        self.assertEqual(len(out.read_text(encoding="utf-8").splitlines()), 5)
        code, o, e = self.go("export", self.p, "--key-file", self.key(), "-o", "-", "--actor", "u1")
        self.assertEqual(code, 0)
        self.assertIn("u1", o)
        self.assertIn("1 件", e)
        sj = self.d / "sj.csv"
        self.go("export", self.p, "--key-file", self.key(), "-o", sj, "--encoding", "cp932")
        self.assertIn("閲覧", sj.read_bytes().decode("cp932"))

    def test_search_oldest(self):
        out = self.go("search", self.p, "--key-file", self.key(), "--oldest", "--limit", "1")[1]
        self.assertTrue(out.lstrip().startswith("1 "))

    def test_env_key(self):
        with mock.patch.dict(os.environ, {"HASHLOG_KEY": K}):
            self.assertEqual(self.go("verify", self.p)[0], 0)

    def key(self):
        return Security.key(self)


class Chain(Base):
    """archive で分けたファイルを、まとめて確かめる"""

    def split(self):
        d = H.dt.date.today() + H.dt.timedelta(days=2)
        self.a = self.l.checkpoint()
        with mock.patch.object(H, "_now", return_value=(d + H.dt.timedelta(days=1)).isoformat() + "T00:00:00.000+09:00"):
            self.l.write("n", "新しい")
        self.old = self.d / "old.db"
        self.assertEqual(self.l.archive(d.isoformat(), self.old, vacuum=True), 5)

    def test_chain_ok(self):
        self.split()
        logs = [H.HashLog(self.p, K, readonly=True), H.HashLog(self.old, K, readonly=True)]
        self.assertEqual(H.verify_chain(logs, [self.a[:2]]), (6, []))
        code, out, _ = self.go("verify", self.old, self.p, "--key-file", Security.key(self))
        self.assertEqual(code, 0)
        self.assertIn("2 ファイル", out)

    def test_chain_detects_wrong_file(self):
        self.split()
        other = self.d / "other.db"
        o = H.HashLog(other, K)
        for _ in range(5):
            o.write("x", "y")
        logs = [H.HashLog(self.p, K, readonly=True), H.HashLog(other, K, readonly=True)]
        self.assertTrue(any("つながらない" in b for b in H.verify_chain(logs)[1]))

    def test_checkpoint_after_archiving_everything(self):
        d = H.dt.date.today() + H.dt.timedelta(days=1)
        last = self.l.checkpoint()
        self.l.archive(d.isoformat(), self.d / "all.db")
        self.assertEqual(self.l.checkpoint()[:2], last[:2])
        self.assertEqual(self.l.verify([last[:2]]), (0, []))
        self.l.write("a", "b")
        self.assertEqual(self.l.verify([last[:2]]), (1, []))

    def test_archive_keeps_tz(self):
        u = H.HashLog(self.d / "u.db", K, tz="UTC")
        u.write("a", "b")
        u.archive((H.dt.date.today() + H.dt.timedelta(days=2)).isoformat(), self.d / "u-old.db")
        self.assertEqual(H.HashLog(self.d / "u-old.db", K, readonly=True).tz, H.dt.timezone.utc)


if __name__ == "__main__":
    unittest.main()
