import csv, io, os, sqlite3, sys, tempfile, threading, unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import hashlog as H
K = "0123456789abcdef0123"
class T(unittest.TestCase):
    def setUp(self): self.t = tempfile.TemporaryDirectory(); self.p = Path(self.t.name) / "a.db"; self.l = H.HashLog(self.p, K); [self.l.write("u%d" % (i % 3), "閲覧", "患者 %05d" % i, "192.0.2.1", 理由="確認", n=i) for i in range(20)]
    def tearDown(self): self.t.cleanup()
    def hack(self, sql, *a):
        c = sqlite3.connect(str(self.p)); c.executescript("drop trigger if exists hashlog_no_update; drop trigger if exists hashlog_no_delete"); c.execute(sql, a); c.commit(); c.close()
    def go(self, *a):
        o = io.StringIO()
        with redirect_stdout(o), redirect_stderr(o): c = H.main([str(x) for x in a])
        return c, o.getvalue()
    def test_ok(self): self.assertEqual(self.l.verify(), (20, []))
    def test_guard(self):
        c = sqlite3.connect(str(self.p))
        for s in ("update hashlog set actor='x' where id=3", "delete from hashlog where id=3"): self.assertRaises(sqlite3.DatabaseError, c.execute, s)
        c.close()
    def test_edit_each_column(self):
        for col in ("at", "actor", "action", "target", "detail", "ip", "prev", "hash"):
            self.tearDown(); self.setUp(); self.hack("update hashlog set %s=%s||'x' where id=5" % (col, col)); self.assertTrue(self.l.verify()[1], col)
    def test_delete_insert_swap(self):
        self.hack("delete from hashlog where id=5"); self.assertIn("5 番がない", self.l.verify()[1][0]); self.tearDown(); self.setUp(); self.hack("delete from hashlog where id=1"); self.assertTrue(self.l.verify()[1])
        self.tearDown(); self.setUp(); self.hack("update hashlog set id=case id when 5 then -1 when 6 then 5 else id end where id in (5,6)"); self.assertTrue(self.l.verify()[1])
    def test_tail_needs_anchor(self):
        i, h, _ = self.l.checkpoint(); self.hack("delete from hashlog where id>15"); self.assertEqual(self.l.verify()[1], []); self.assertIn("消されている", self.l.verify([(i, h)])[1][0]); [self.l.write("x", "y") for _ in range(9)]; self.assertIn("控えた時点と違う", self.l.verify([(i, h)])[1][0])
    def test_rebuild_without_key(self):
        c = sqlite3.connect(str(self.p)); rows = c.execute("select id,at,actor,action,target,detail,ip from hashlog order by id").fetchall(); c.close(); f = H.HashLog.__new__(H.HashLog); f.key = None; prev = H.START
        for r in rows: r = list(r); r[2] = "x"; h = f._hash(prev, r); self.hack("update hashlog set actor='x',prev=?,hash=? where id=?", prev, h, r[0]); prev = h
        self.assertTrue(self.l.verify()[1])
    def test_key_rules(self): self.assertRaises(H.HashLogError, H.HashLog, self.p, None); self.assertRaises(H.HashLogError, H.HashLog, self.p, "short"); self.assertTrue(H.HashLog(self.p, K + "x").verify()[1]); self.assertRaises(H.HashLogError, self.l.write, "", "x")
    def test_concurrent(self):
        def w(): l = H.HashLog(self.p, K); [l.write("t", "a") for _ in range(25)]
        ts = [threading.Thread(target=w) for _ in range(6)]; [t.start() for t in ts]; [t.join() for t in ts]; self.assertEqual(self.l.verify(), (170, []))
    def test_same_transaction(self):
        c = sqlite3.connect(str(self.p)); c.execute("create table biz(x)"); c.commit(); c.execute("insert into biz values(1)"); self.l.write("a", "登録", con=c); c.rollback(); self.assertEqual(self.l.verify()[0], 20); c.execute("insert into biz values(1)"); self.l.write("a", "登録", con=c); c.commit(); c.close(); self.assertEqual(self.l.verify(), (21, []))
    def test_archive(self):
        a = self.l.checkpoint(); d = H.dt.date.today() + H.dt.timedelta(days=2)
        with mock.patch.object(H, "_now", return_value=(d + H.dt.timedelta(days=1)).isoformat() + "T00:00:00.000+09:00"): self.l.write("n", "新しい")
        o = Path(self.t.name) / "old.db"; self.assertEqual(self.l.archive(d.isoformat(), o), 20); self.assertEqual(self.l.verify([a[:2]]), (1, [])); old = H.HashLog(o, K, create=False); self.assertEqual(old.verify([a[:2]]), (20, [])); self.assertEqual(self.l.checkpoint()[0], 21); c = sqlite3.connect(str(self.p)); self.assertRaises(sqlite3.DatabaseError, c.execute, "delete from hashlog"); c.close()
        self.hack("update hashlog_meta set v=replace(v,'20','19') where k='base'"); self.assertTrue(self.l.verify()[1])
    def test_search_export(self):
        self.assertEqual(len(self.l.search(actor="u1")), 7); self.assertEqual(len(self.l.search(target="00007")), 1); self.assertEqual(self.l.search(target="%"), []); self.assertEqual(self.l.search(since="2000-01-01", until="2000-01-02"), []); self.l.write("=1+1", "@x", "-1"); r = list(csv.reader(io.StringIO(H.to_csv(self.l.search(limit=1))))); self.assertEqual(r[1][2:5], ["'=1+1", "'@x", "'-1"])
    def test_cli(self):
        k = Path(self.t.name) / "k"; self.assertEqual(self.go("newkey", k)[0], 0); self.assertEqual(self.go("newkey", k)[0], 1); b = Path(self.t.name) / "b.db"; self.assertEqual(self.go("add", b, "tanaka", "印刷", "帳票", "--key-file", k)[0], 0); an = Path(self.t.name) / "an"; self.go("checkpoint", b, "--key-file", k, "-o", an); self.assertEqual(self.go("verify", b, "--key-file", k, "--anchor", an)[0], 0); self.assertEqual(self.go("verify", b)[0], 1); self.assertEqual(self.go("verify", self.p.with_name("nai"), "--key-file", k)[0], 1); self.assertFalse(self.p.with_name("nai").exists()); self.assertIn("tanaka", self.go("search", b, "--key-file", k)[1])
if __name__ == "__main__": unittest.main()
