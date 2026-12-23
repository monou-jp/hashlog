#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""hashlog - 書き換えや削除に気づける操作ログ（SQLite、1ファイル）

プログラムから:
    from hashlog import HashLog
    log = HashLog("audit.db", key=open("/home/you/hashlog.key").read())
    log.write("tanaka", "患者情報を閲覧", "患者 00123", ip="192.0.2.10")

コマンド:
    python3 hashlog.py verify audit.db --key-file ~/hashlog.key      書き換えがないか確かめる
    python3 hashlog.py search audit.db --actor tanaka --since 2026-12-01
    python3 hashlog.py export audit.db -o 操作ログ.csv
"""
import argparse
import contextlib
import csv
import datetime as dt
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import sqlite3
import sys
from pathlib import Path

__version__ = "1.0.0"
START = "0" * 64
COLS = ("id", "at", "actor", "action", "target", "detail", "ip")
SCHEMA = """
CREATE TABLE IF NOT EXISTS hashlog(
  id INTEGER PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  target TEXT NOT NULL, detail TEXT NOT NULL, ip TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS hashlog_at ON hashlog(at);
CREATE INDEX IF NOT EXISTS hashlog_actor ON hashlog(actor, at);
CREATE TABLE IF NOT EXISTS hashlog_meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""
# うっかりの変更・削除を SQLite 側で断る（悪意のある人は外せるので、検出は hash で行う）
GUARDS = """
CREATE TRIGGER IF NOT EXISTS hashlog_no_update BEFORE UPDATE ON hashlog BEGIN SELECT RAISE(ABORT, 'hashlog: 記録は変更できません'); END;
CREATE TRIGGER IF NOT EXISTS hashlog_no_delete BEFORE DELETE ON hashlog BEGIN SELECT RAISE(ABORT, 'hashlog: 記録は削除できません'); END;
"""


class HashLogError(Exception):
    pass


def _now():
    return dt.datetime.now(dt.timezone(dt.timedelta(hours=9))).isoformat(timespec="milliseconds")      # 日本時間


class HashLog:
    """key を渡すと HMAC になり、key を知らない人は記録を作り直せない。運用では必ず渡すこと"""

    def __init__(self, db, key=None, create=True):
        self.path = Path(db)
        key = key.strip() if isinstance(key, str) else key
        if isinstance(key, str):
            key = key.encode("utf-8")
        if key is not None and len(key) < 16:
            raise HashLogError("key は16文字以上にしてください")
        self.key = key
        if not create and not self.path.is_file():
            raise HashLogError("ログがありません: %s" % self.path)
        with self._open() as con:
            if not create and not con.execute("SELECT 1 FROM sqlite_master WHERE name='hashlog'").fetchone():
                raise HashLogError("hashlog の記録がありません: %s" % self.path)
            self.setup(con)
            mode = con.execute("SELECT v FROM hashlog_meta WHERE k='mode'").fetchone()
            want = "hmac" if self.key else "plain"
            if not mode:
                con.execute("INSERT OR IGNORE INTO hashlog_meta VALUES('mode', ?)", (want,))
            elif mode[0] != want:
                raise HashLogError("このログは key %sで作られています" % ("あり" if mode[0] == "hmac" else "なし"))

    @contextlib.contextmanager
    def _open(self):
        con = sqlite3.connect(str(self.path), timeout=30, isolation_level=None)
        try:
            yield con
        finally:
            con.close()

    @staticmethod
    def setup(con):
        have = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE name LIKE 'hashlog%'")}
        if not {"hashlog", "hashlog_meta", "hashlog_no_update", "hashlog_no_delete"} <= have:
            con.executescript(SCHEMA + GUARDS)

    def _hash(self, prev, row):
        # 項目の区切りをまぎれさせないよう JSON の配列にしてから計算する
        data = json.dumps([prev] + list(row), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return hmac.new(self.key, data, hashlib.sha256).hexdigest() if self.key else hashlib.sha256(data).hexdigest()

    def _base(self, con):
        """古い記録を切り離したあとの、つながりの起点。(番号, hash)"""
        r = con.execute("SELECT v FROM hashlog_meta WHERE k='base'").fetchone()
        if not r:
            return 0, START
        b = json.loads(r[0])
        if not hmac.compare_digest(b["sign"], self._hash("base", [b["id"], b["hash"]])):
            raise HashLogError("保管済みの記録とのつながり（起点）が書き換えられています")
        return b["id"], b["hash"]

    def write(self, actor, action, target="", ip="", con=None, **detail):
        """1件記録して番号を返す。
        con に業務データと同じ接続を渡すと、同じトランザクションに入る（業務の更新だけ・記録だけ、が起きない）"""
        if not str(actor).strip() or not str(action).strip():
            raise HashLogError("actor（誰が）と action（何をした）は必ず指定してください")
        vals = [str(actor), str(action), str(target), json.dumps(detail, ensure_ascii=False, sort_keys=True, default=str), str(ip or "")]
        vals = [v.encode("utf-8", "replace").decode("utf-8") for v in vals]
        if con is not None:
            if not con.in_transaction:
                con.execute("BEGIN IMMEDIATE")
            return self._append(con, vals)
        with self._open() as c:
            c.execute("BEGIN IMMEDIATE")                  # 同時に書いても、つながりが枝分かれしない
            try:
                n = self._append(c, vals)
                c.execute("COMMIT")
                return n
            except BaseException:
                c.execute("ROLLBACK")
                raise

    def _append(self, con, vals):
        last = con.execute("SELECT id, hash FROM hashlog ORDER BY id DESC LIMIT 1").fetchone() or self._base(con)
        row = [last[0] + 1, _now()] + vals
        con.execute("INSERT INTO hashlog(id,at,actor,action,target,detail,ip,prev,hash) VALUES(?,?,?,?,?,?,?,?,?)", row + [last[1], self._hash(last[1], row)])
        return row[0]

    def verify(self, anchors=()):
        """(件数, 問題のリスト)。anchors は checkpoint で控えた (番号, hash)"""
        bad, n = [], 0
        with self._open() as con:
            con.execute("BEGIN")
            try:
                pid, prev = self._base(con)
            except HashLogError as e:
                return 0, [str(e)]
            first, seen, last_at = pid, {}, ""
            seen[pid] = prev
            want = {i for i, _ in anchors}
            for r in con.execute("SELECT id,at,actor,action,target,detail,ip,prev,hash FROM hashlog ORDER BY id"):
                n += 1
                if r[0] != pid + 1:
                    bad.append("%d 番から %d 番までがない" % (pid + 1, r[0] - 1) if r[0] - pid > 2 else "%d 番がない" % (pid + 1))
                elif r[7] != prev:
                    bad.append("%d 番と、その前の記録がつながらない" % r[0])
                if not hmac.compare_digest(self._hash(r[7], r[:7]), r[8]):
                    bad.append("%d 番の内容が書き換えられている（%s %s）" % (r[0], r[1][:19].replace("T", " "), r[2]))
                if r[1] < last_at:
                    bad.append("%d 番の日時が、前の記録より古い（サーバの時計が戻った可能性もある）" % r[0])
                pid, prev, last_at = r[0], r[8], r[1]
                if pid in want:
                    seen[pid] = prev
                if len(bad) >= 100:
                    bad.append("問題が多いため、ここで止めました")
                    break
            con.execute("ROLLBACK")
        for i, h in anchors:
            if i < first:
                continue                                      # 保管済みの範囲。保管したファイルのほうで確かめる
            if i > pid:
                bad.append("%d 番より後が消されている（控えには %d 番まである）" % (pid, i))
            elif seen.get(i) != h:
                bad.append("%d 番が、控えた時点と違う" % i)
        return n, bad

    def checkpoint(self):
        with self._open() as con:
            return con.execute("SELECT id, hash, at FROM hashlog ORDER BY id DESC LIMIT 1").fetchone()

    def search(self, actor=None, action=None, target=None, text=None, since=None, until=None, limit=100, newest=True):
        w, v = [], []
        esc = lambda s: "%" + re.sub(r"([%_\\])", r"\\\1", s) + "%"
        if actor:
            w.append("actor = ?"); v.append(actor)
        for c, s in (("action", action), ("target", target)):
            if s:
                w.append(c + " LIKE ? ESCAPE '\\'"); v.append(esc(s))
        if text:
            w.append("(actor LIKE ? ESCAPE '\\' OR action LIKE ? ESCAPE '\\' OR target LIKE ? ESCAPE '\\' OR detail LIKE ? ESCAPE '\\')"); v += [esc(text)] * 4
        if since:
            w.append("at >= ?"); v.append(day(since))
        if until:
            w.append("at < ?"); v.append(day(until, 1))         # 指定した日を含む
        sql = "SELECT id,at,actor,action,target,detail,ip FROM hashlog" + (" WHERE " + " AND ".join(w) if w else "") + " ORDER BY id" + (" DESC" if newest else "") + (" LIMIT %d" % limit if limit else "")
        with self._open() as con:
            return [dict(zip(COLS, r)) for r in con.execute(sql, v)]

    def archive(self, before, out):
        """before より前の記録を別ファイルに移し、残りのつながりを保つ"""
        out = Path(out)
        if out.exists():
            raise HashLogError("すでにファイルがあります: %s" % out)
        n, bad = self.verify()
        if bad:
            raise HashLogError("記録に問題があるため、移せません: " + bad[0])
        with self._open() as con:
            con.execute("BEGIN IMMEDIATE")
            try:
                last = con.execute("SELECT max(id) FROM hashlog WHERE at < ?", (day(before),)).fetchone()[0]
                if not last:
                    raise HashLogError("%s より前の記録はありません" % before)
                rows = con.execute("SELECT * FROM hashlog WHERE id <= ? ORDER BY id", (last,)).fetchall()
                base = self._base(con)
                with contextlib.closing(sqlite3.connect(str(out), isolation_level=None)) as o:
                    o.executescript(SCHEMA)
                    o.execute("BEGIN")
                    o.execute("INSERT INTO hashlog_meta VALUES('mode', ?)", ("hmac" if self.key else "plain",))
                    self._set_base(o, *base)
                    o.executemany("INSERT INTO hashlog VALUES(?,?,?,?,?,?,?,?,?)", rows)
                    o.execute("COMMIT")
                    o.executescript(GUARDS)
                m, bad = HashLog(out, self.key, create=False).verify()
                if bad or m != len(rows):
                    raise HashLogError("移した先の確認に失敗しました")
                con.execute("DROP TRIGGER hashlog_no_delete")
                con.execute("DELETE FROM hashlog WHERE id <= ?", (last,))
                self._set_base(con, last, rows[-1][8])
                con.execute(GUARDS.strip().splitlines()[1])
                con.execute("COMMIT")
            except BaseException:
                con.execute("ROLLBACK")
                with contextlib.suppress(FileNotFoundError):
                    out.unlink()
                raise
        return len(rows)

    def _set_base(self, con, i, h):
        con.execute("INSERT OR REPLACE INTO hashlog_meta VALUES('base', ?)", (json.dumps({"id": i, "hash": h, "sign": self._hash("base", [i, h])}),))


def day(s, plus=0):
    try:
        return (dt.date.fromisoformat(str(s)[:10]) + dt.timedelta(days=plus)).isoformat()
    except ValueError:
        raise HashLogError("日付は 2026-12-23 の形で指定してください: %s" % s)


def to_csv(rows):
    f = io.StringIO()
    w = csv.writer(f, lineterminator="\r\n")
    w.writerow(["番号", "日時", "利用者", "操作", "対象", "詳細", "接続元"])
    # 表計算ソフトで開いたときに、値が数式として動かないようにする
    safe = lambda v: "'" + v if isinstance(v, str) and re.match(r"^[\s\u3000]*[=+\-@＝＋－＠]", v) else v
    for r in rows:
        w.writerow([r["id"], r["at"][:19].replace("T", " ")] + [safe(r[c]) for c in ("actor", "action", "target")] + [safe("" if r["detail"] == "{}" else r["detail"]), r["ip"]])
    return f.getvalue()


def read_anchors(path):
    out = []
    for l in Path(path).read_text(encoding="utf-8").splitlines():
        m = re.search(r"\b(\d+)\s+([0-9a-f]{64})\b", l)
        if m:
            out.append((int(m.group(1)), m.group(2)))
    if not out:
        raise HashLogError("控えの行が見つかりません: %s" % path)
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(prog="hashlog", description="書き換えや削除に気づける操作ログ")
    ap.add_argument("--version", action="version", version="hashlog " + __version__)
    sub = ap.add_subparsers(dest="cmd", metavar="命令")
    def cmd(name, text):
        p = sub.add_parser(name, help=text)
        p.add_argument("db", help="ログのファイル（SQLite）")
        p.add_argument("--key-file", metavar="FILE", help="key を書いたファイル（環境変数 HASHLOG_KEY でも可）")
        return p
    p = sub.add_parser("newkey", help="key のファイルを作る")
    p.add_argument("file")
    p = cmd("add", "1件記録する")
    p.add_argument("actor", help="誰が")
    p.add_argument("action", help="何をした")
    p.add_argument("target", nargs="?", default="", help="何に対して")
    p = cmd("verify", "書き換えや削除がないか確かめる")
    p.add_argument("--anchor", metavar="FILE", help="checkpoint で控えたファイル。末尾の削除も見つけられる")
    p.add_argument("-q", "--quiet", action="store_true", help="問題がなければ何も出さない（cron 向け）")
    p = cmd("checkpoint", "今の最後の記録を控える（別の場所に保存する）")
    p.add_argument("-o", "--output", metavar="FILE", help="このファイルに追記する")
    for name, text in (("search", "探す"), ("export", "CSV に書き出す")):
        p = cmd(name, text)
        p.add_argument("--actor", help="利用者（完全一致）")
        p.add_argument("--action", help="操作（一部でも可）")
        p.add_argument("--target", help="対象（一部でも可）")
        p.add_argument("--text", help="どこかに含まれる言葉")
        p.add_argument("--since", metavar="日付", help="この日から")
        p.add_argument("--until", metavar="日付", help="この日まで")
        if name == "search":
            p.add_argument("--limit", type=int, default=30, help="件数（既定 30、0 で全部）")
        else:
            p.add_argument("-o", "--output", required=True, metavar="FILE")
            p.add_argument("--encoding", default="utf-8-sig", help="文字コード（既定 utf-8-sig）")
    p = cmd("archive", "古い記録を別ファイルに移す")
    p.add_argument("--before", required=True, metavar="日付", help="この日より前を移す")
    p.add_argument("-o", "--output", required=True, metavar="FILE")
    a = ap.parse_args(argv)
    if not a.cmd:
        ap.print_help()
        return 2
    for s in (sys.stdout, sys.stderr):
        if hasattr(s, "reconfigure"):
            s.reconfigure(errors="replace")
    try:
        return run(a)
    except HashLogError as e:
        print("[ NG ] %s" % e, file=sys.stderr)
        return 1
    except (OSError, sqlite3.Error, LookupError) as e:
        print("[ NG ] %s: %s" % (type(e).__name__, e), file=sys.stderr)
        return 1


def run(a):
    if a.cmd == "newkey":
        fd = os.open(a.file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_hex(32) + "\n")
        print("[ OK ] key を作りました: %s\n       なくすと検証できなくなります。ログとは別の場所にも控えてください" % a.file)
        return 0
    key = Path(a.key_file).read_text(encoding="utf-8") if a.key_file else os.environ.get("HASHLOG_KEY")
    log = HashLog(a.db, key, create=a.cmd == "add")
    if a.cmd == "add":
        print("[ OK ] %d 番として記録しました" % log.write(a.actor, a.action, a.target))
        return 0
    if a.cmd == "verify":
        n, bad = log.verify(read_anchors(a.anchor) if a.anchor else ())
        for b in bad:
            print("[ NG ] " + b)
        if not bad and not a.quiet:
            print("[ OK ] %s 件すべて、記録したときのままです" % format(n, ","))
            if not a.anchor:
                print("[情報] 末尾の記録だけが消された場合は、これだけでは気づけません。checkpoint の控えと --anchor を使ってください")
            if not key:
                print("[注意] key なしのログです。仕組みを知っている人なら、全体を作り直せます")
        return 1 if bad else 0
    if a.cmd == "checkpoint":
        c = log.checkpoint()
        if not c:
            raise HashLogError("まだ記録がありません")
        line = "%s  %d %s" % (c[2][:19].replace("T", " "), c[0], c[1])
        if a.output:
            with open(a.output, "a", encoding="utf-8") as f:
                f.write(line + "\n")
            print("[ OK ] 控えました: %s" % a.output)
        else:
            print(line)
        return 0
    if a.cmd == "archive":
        print("[ OK ] %d 件を移しました: %s" % (log.archive(a.before, a.output), a.output))
        return 0
    rows = log.search(a.actor, a.action, a.target, a.text, a.since, a.until, a.limit if a.cmd == "search" else 0, a.cmd == "search")
    if a.cmd == "export":
        Path(a.output).write_bytes(to_csv(rows).encode(a.encoding, "replace"))
        print("[ OK ] %d 件を書き出しました: %s" % (len(rows), a.output))
        return 0
    for r in rows:
        print("%6d  %s  %s  %s  %s%s" % (r["id"], r["at"][:19].replace("T", " "), r["actor"], r["action"], r["target"], "" if r["detail"] == "{}" else "  " + r["detail"]))
    print("%d 件" % len(rows))
    return 0


if __name__ == "__main__":
    sys.exit(main())
