#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""hashlog - 書き換えや削除に気づける操作ログ（SQLite、1ファイル、標準ライブラリのみ）

プログラムから:
    from hashlog import HashLog
    log = HashLog("audit.db", key_file="/home/you/hashlog.key")
    log.write("tanaka", "患者情報を閲覧", "患者 00123", ip="192.0.2.10")

コマンド:
    python3 hashlog.py newkey ~/hashlog.key
    python3 hashlog.py verify audit.db --key-file ~/hashlog.key          書き換えがないか確かめる
    python3 hashlog.py search audit.db --key-file ~/hashlog.key --actor tanaka --since 2026-12-01
    python3 hashlog.py export audit.db --key-file ~/hashlog.key -o 操作ログ.csv

詳しくは https://monou-jp.github.io/hashlog/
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
import warnings
from pathlib import Path

__version__ = "1.1.0"
__all__ = ["HashLog", "HashLogError", "verify_chain", "load_key", "read_anchors", "to_csv", "write_csv", "write_jsonl", "main"]

START = "0" * 64
COLS = ("id", "at", "actor", "action", "target", "detail", "ip")
JST = dt.timezone(dt.timedelta(hours=9))
SCHEMA = """
CREATE TABLE IF NOT EXISTS hashlog(
  id INTEGER PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  target TEXT NOT NULL, detail TEXT NOT NULL, ip TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS hashlog_at ON hashlog(at);
CREATE INDEX IF NOT EXISTS hashlog_actor ON hashlog(actor, at);
CREATE TABLE IF NOT EXISTS hashlog_meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""
# うっかりの変更・削除を SQLite 側で断る（悪意のある人は外せるので、検出は hash で行う）
GUARD_UPDATE = "CREATE TRIGGER IF NOT EXISTS hashlog_no_update BEFORE UPDATE ON hashlog BEGIN SELECT RAISE(ABORT, 'hashlog: 記録は変更できません'); END;"
GUARD_DELETE = "CREATE TRIGGER IF NOT EXISTS hashlog_no_delete BEFORE DELETE ON hashlog BEGIN SELECT RAISE(ABORT, 'hashlog: 記録は削除できません'); END;"
GUARDS = GUARD_UPDATE + "\n" + GUARD_DELETE + "\n"
_NEEDED = {"hashlog", "hashlog_meta", "hashlog_no_update", "hashlog_no_delete"}
_LIMIT = 100                                                    # verify が報告する問題の上限


class HashLogError(Exception):
    pass


def _now(tz=JST):
    return dt.datetime.now(tz).isoformat(timespec="milliseconds")


def parse_tz(v):
    """"+09:00" / "-0500" / "UTC" / datetime.tzinfo を datetime.timezone にする"""
    if isinstance(v, dt.tzinfo):
        off = dt.datetime.now(v).utcoffset()
        return dt.timezone(off)
    s = str(v).strip().upper()
    if s in ("UTC", "Z", "GMT"):
        return dt.timezone.utc
    m = re.fullmatch(r"(?:UTC)?([+-])(\d{1,2})(?::?(\d{2}))?", s)
    if not m or int(m.group(2)) > 23 or int(m.group(3) or 0) > 59:
        raise HashLogError("時差は +09:00 や UTC の形で指定してください: %s" % v)
    mins = int(m.group(2)) * 60 + int(m.group(3) or 0)
    return dt.timezone(dt.timedelta(minutes=-mins if m.group(1) == "-" else mins))


def _tz_text(tz):
    return dt.datetime(2000, 1, 1, tzinfo=tz).isoformat()[19:]      # "+09:00"


def load_key(path):
    """key のファイルを読む（前後の空白・改行と BOM は除く）"""
    return Path(path).read_text(encoding="utf-8-sig").strip()


def _eq(expect, got):
    """改ざんされた値（文字列以外も含む）でも落ちずに比べる"""
    return isinstance(got, str) and hmac.compare_digest(expect.encode("ascii"), got.encode("utf-8", "surrogateescape"))


def _text(b):
    # 不正な UTF-8 が入れられていても読み出しで落ちないようにする（hash が合わなくなるので検出される）
    return b.decode("utf-8", "surrogateescape")


class HashLog:
    """操作ログ。key を渡すと HMAC になり、key を知らない人は記録を作り直せない。運用では必ず渡すこと

    db        SQLite のファイル
    key       合言葉（16文字以上）。key_file でファイルから読むこともできる
    create    ファイルがなければ作る
    readonly  読み取り専用で開く（verify / search など。監査用のコピーにも使える）
    tz        記録する時刻の時差（作るときだけ指定できる。既定は日本時間 +09:00）
    """

    def __init__(self, db, key=None, create=True, *, key_file=None, readonly=False, tz=None):
        if str(db) == ":memory:" or str(db).startswith("file:"):
            raise HashLogError("ログのファイルのパスを指定してください（:memory: や URI は使えません）")
        if key is not None and key_file is not None:
            raise HashLogError("key と key_file は、どちらか一方だけを指定してください")
        if key_file is not None:
            key = load_key(key_file)
        if isinstance(key, str):
            key = key.strip().lstrip("﻿").encode("utf-8")
        if key is not None and len(key) < 16:
            raise HashLogError("key は16文字以上にしてください")
        self.path = Path(db)
        self.key = key
        self.readonly = bool(readonly)
        if self.readonly:
            create = False
        if not create and not self.path.is_file():
            raise HashLogError("ログがありません: %s" % self.path)
        want = "hmac" if self.key else "plain"
        with self._open() as con:
            have = self._names(con)
            if "hashlog" not in have and not create:
                raise HashLogError("hashlog の記録がありません: %s" % self.path)
            if not self.readonly and not _NEEDED <= have:
                self.setup(con)
                have = self._names(con)
            self.guarded = {"hashlog_no_update", "hashlog_no_delete"} <= have
            meta = dict(con.execute("SELECT k, v FROM hashlog_meta")) if "hashlog_meta" in have else {}
            mode, new = meta.get("mode"), False
            if mode is None:
                if self.readonly:
                    raise HashLogError("ログの設定（mode）が見つかりません: %s" % self.path)
                con.execute("INSERT OR IGNORE INTO hashlog_meta VALUES('mode', ?)", (want,))
                mode = con.execute("SELECT v FROM hashlog_meta WHERE k='mode'").fetchone()[0]
                new = mode == want
                if new and want == "plain":
                    warnings.warn("hashlog: key なしでログを作りました。仕組みを知っている人なら、全体を作り直せます", stacklevel=2)
            if mode != want:
                raise HashLogError("このログは key %sで作られています" % ("あり" if mode == "hmac" else "なし"))
            if "tz" not in meta and new:
                con.execute("INSERT OR IGNORE INTO hashlog_meta VALUES('tz', ?)", (_tz_text(parse_tz(tz) if tz is not None else JST),))
                meta["tz"] = con.execute("SELECT v FROM hashlog_meta WHERE k='tz'").fetchone()[0]
            self.tz = parse_tz(meta.get("tz", "+09:00"))                 # 1.0 で作ったログは日本時間
            if tz is not None and _tz_text(parse_tz(tz)) != _tz_text(self.tz):
                raise HashLogError("このログの時刻は %s で記録されています" % _tz_text(self.tz))
        self.mode = mode

    def __repr__(self):
        return "HashLog(%r, mode=%r)" % (str(self.path), self.mode)

    @contextlib.contextmanager
    def _open(self):
        if self.readonly:
            con = sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True, timeout=30, isolation_level=None)
        else:
            con = sqlite3.connect(str(self.path), timeout=30, isolation_level=None)
        con.text_factory = _text
        try:
            yield con
        finally:
            con.close()

    @staticmethod
    def _names(con):
        return {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE name LIKE 'hashlog%'")}

    @staticmethod
    def setup(con):
        """表とトリガーを作る（業務 DB に入れるときに、移行の中で呼んでもよい）"""
        if not _NEEDED <= HashLog._names(con):
            con.executescript(SCHEMA + GUARDS)

    def _hash(self, prev, row):
        # 項目の区切りをまぎれさせないよう JSON の配列にしてから計算する
        data = json.dumps([prev] + list(row), ensure_ascii=False, separators=(",", ":")).encode("utf-8", "surrogateescape")
        return hmac.new(self.key, data, hashlib.sha256).hexdigest() if self.key else hashlib.sha256(data).hexdigest()

    def _base(self, con):
        """古い記録を切り離したあとの、つながりの起点。(番号, hash, 日時)"""
        r = con.execute("SELECT v FROM hashlog_meta WHERE k='base'").fetchone()
        if not r:
            return 0, START, ""
        try:
            b = json.loads(r[0])
            i, h = b["id"], b["hash"]
            ok = type(i) is int and isinstance(h, str) and _eq(self._hash("base", [i, h]), b["sign"])
        except (ValueError, TypeError, KeyError):
            ok = False
        if not ok:
            raise HashLogError("保管済みの記録とのつながり（起点）が書き換えられています")
        at = b.get("at")
        return i, h, at if isinstance(at, str) else ""

    def _set_base(self, con, i, h, at=""):
        con.execute("INSERT OR REPLACE INTO hashlog_meta VALUES('base', ?)",
                    (json.dumps({"id": i, "hash": h, "sign": self._hash("base", [i, h]), "at": at}),))

    def _check_con(self, con):
        files = [r[2] for r in con.execute("PRAGMA database_list") if r[1] == "main"]
        same = files and files[0] and os.path.normcase(os.path.realpath(files[0])) == os.path.normcase(os.path.realpath(str(self.path)))
        if not same:
            raise HashLogError("con には、このログと同じファイル（%s）への接続を渡してください" % self.path)

    def write(self, actor, action, target="", ip="", con=None, **detail):
        """1件記録して番号を返す。detail に好きな項目を足せる（例: 画面="詳細"）

        con に、このログと同じファイルへの業務の接続を渡すと、同じトランザクションに入る
        （業務の更新だけ・記録だけ、が起きない）。その場合 commit は呼び出し側で行う"""
        if self.readonly:
            raise HashLogError("読み取り専用で開いています")
        if not str(actor).strip() or not str(action).strip():
            raise HashLogError("actor（誰が）と action（何をした）は必ず指定してください")
        vals = [str(actor), str(action), str(target), json.dumps(detail, ensure_ascii=False, sort_keys=True, default=str), str(ip or "")]
        vals = [v.encode("utf-8", "replace").decode("utf-8") for v in vals]
        if con is not None:
            self._check_con(con)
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
        row = [last[0] + 1, _now(self.tz)] + vals
        con.execute("INSERT INTO hashlog(id,at,actor,action,target,detail,ip,prev,hash) VALUES(?,?,?,?,?,?,?,?,?)", row + [last[1], self._hash(last[1], row)])
        return row[0]

    def _scan(self, want=()):
        """1ファイル分を確かめる"""
        s = {"log": self, "n": 0, "bad": [], "first": 0, "base": START, "last": 0, "hash": START, "seen": {}, "stopped": False}
        with self._open() as con:
            con.execute("BEGIN")                          # 読んでいる途中に書き込まれても、同じ時点の内容を見る
            try:
                pid, prev, _ = self._base(con)
            except HashLogError as e:
                s["bad"].append(str(e))
                s["stopped"] = True
                return s
            s["first"], s["base"], s["seen"][pid] = pid, prev, prev
            bad, last_at = s["bad"], ""
            for r in con.execute("SELECT id,at,actor,action,target,detail,ip,prev,hash FROM hashlog ORDER BY id"):
                s["n"] += 1
                if not all(isinstance(x, str) for x in r[1:]):
                    bad.append("%d 番の内容が書き換えられている（文字以外の値が入っている）" % r[0])
                    pid, prev = r[0], r[8] if isinstance(r[8], str) else ""
                else:
                    if r[0] <= pid:
                        bad.append("%d 番の次に %d 番がある（番号の並びがおかしい）" % (pid, r[0]))
                    elif r[0] != pid + 1:
                        bad.append("%d 番から %d 番までがない" % (pid + 1, r[0] - 1) if r[0] - pid > 2 else "%d 番がない" % (pid + 1))
                    elif r[7] != prev:
                        bad.append("%d 番と、その前の記録がつながらない" % r[0])
                    if not _eq(self._hash(r[7], r[:7]), r[8]):
                        bad.append("%d 番の内容が書き換えられている（%s %s）" % (r[0], r[1][:19].replace("T", " "), _show(r[2])))
                    if r[1] < last_at:
                        bad.append("%d 番の日時が、前の記録より古い（サーバの時計が戻った可能性もある）" % r[0])
                    pid, prev, last_at = r[0], r[8], r[1]
                if pid in want:
                    s["seen"][pid] = prev
                if len(bad) >= _LIMIT:
                    bad.append("問題が多いため、ここで止めました")
                    s["stopped"] = True
                    break
            s["last"], s["hash"] = pid, prev
        return s

    def verify(self, anchors=()):
        """(件数, 問題のリスト)。anchors は checkpoint で控えた (番号, hash) のリスト"""
        return verify_chain([self], anchors)

    def checkpoint(self):
        """今の最後の記録 (番号, hash, 日時)。記録がなければ None"""
        with self._open() as con:
            r = con.execute("SELECT id, hash, at FROM hashlog ORDER BY id DESC LIMIT 1").fetchone()
            if r:
                return r
            i, h, at = self._base(con)                    # すべて保管に移したあと
            return (i, h, at) if i else None

    def info(self):
        """件数や期間などの概要"""
        with self._open() as con:
            n, lo, hi = con.execute("SELECT count(*), min(id), max(id) FROM hashlog").fetchone()
            a0, a1 = con.execute("SELECT min(at), max(at) FROM hashlog").fetchone()
            try:
                base = self._base(con)[0]
            except HashLogError:
                base = None
        return {"path": str(self.path), "mode": self.mode, "tz": _tz_text(self.tz), "count": n, "first_id": lo, "last_id": hi,
                "first_at": a0, "last_at": a1, "archived_until": base, "guarded": self.guarded, "size": self.path.stat().st_size}

    @staticmethod
    def _where(actor=None, action=None, target=None, text=None, since=None, until=None):
        w, v = [], []
        esc = lambda s: "%" + re.sub(r"([%_\\])", r"\\\1", str(s)) + "%"
        if actor:
            w.append("actor = ?"); v.append(str(actor))
        for c, s in (("action", action), ("target", target)):
            if s:
                w.append(c + " LIKE ? ESCAPE '\\'"); v.append(esc(s))
        if text:
            w.append("(" + " OR ".join(c + " LIKE ? ESCAPE '\\'" for c in ("actor", "action", "target", "detail", "ip")) + ")"); v += [esc(text)] * 5
        if since:
            w.append("at >= ?"); v.append(day(since))
        if until:
            w.append("at < ?"); v.append(day(until, 1))         # 指定した日を含む
        return (" WHERE " + " AND ".join(w) if w else ""), v

    def iter_rows(self, actor=None, action=None, target=None, text=None, since=None, until=None, newest=False, limit=0):
        """条件に合う記録を1件ずつ返す（大量の書き出し向け。既定は古い順）"""
        where, v = self._where(actor, action, target, text, since, until)
        sql = "SELECT id,at,actor,action,target,detail,ip FROM hashlog" + where + " ORDER BY id" + (" DESC" if newest else "")
        if limit and int(limit) > 0:
            sql += " LIMIT %d" % int(limit)
        with self._open() as con:
            for r in con.execute(sql, v):
                yield dict(zip(COLS, r))

    def search(self, actor=None, action=None, target=None, text=None, since=None, until=None, limit=100, newest=True):
        """条件に合う記録のリスト（既定は新しい順に100件）。actor は完全一致、action / target / text は部分一致"""
        return list(self.iter_rows(actor, action, target, text, since, until, newest, limit))

    def archive(self, before, out, vacuum=False):
        """before（日付）より前の記録を別ファイルに移し、残りのつながりを保つ。移した件数を返す"""
        if self.readonly:
            raise HashLogError("読み取り専用で開いています")
        out = Path(out)
        if out.exists():
            raise HashLogError("すでにファイルがあります: %s" % out)
        n, bad = self.verify()
        if bad:
            raise HashLogError("記録に問題があるため、移せません: " + bad[0])
        with self._open() as con:
            con.execute("BEGIN IMMEDIATE")
            made = False
            try:
                last = con.execute("SELECT max(id) FROM hashlog WHERE at < ?", (day(before),)).fetchone()[0]
                if not last:
                    raise HashLogError("%s より前の記録はありません" % before)
                rows = con.execute("SELECT id,at,actor,action,target,detail,ip,prev,hash FROM hashlog WHERE id <= ? ORDER BY id", (last,)).fetchall()
                base = self._base(con)
                with contextlib.closing(sqlite3.connect(str(out), isolation_level=None)) as o:
                    made = True
                    o.executescript(SCHEMA)
                    o.execute("BEGIN")
                    o.executemany("INSERT INTO hashlog_meta VALUES(?, ?)", [("mode", self.mode), ("tz", _tz_text(self.tz))])
                    if base[0]:
                        self._set_base(o, *base)
                    o.executemany("INSERT INTO hashlog VALUES(?,?,?,?,?,?,?,?,?)", rows)
                    o.execute("COMMIT")
                    o.executescript(GUARDS)
                m, bad = HashLog(out, self.key, readonly=True).verify()
                if bad or m != len(rows):
                    raise HashLogError("移した先の確認に失敗しました")
                con.execute("DROP TRIGGER IF EXISTS hashlog_no_delete")
                con.execute("DELETE FROM hashlog WHERE id <= ?", (last,))
                self._set_base(con, last, rows[-1][8], rows[-1][1])
                con.execute(GUARD_DELETE)
                con.execute("COMMIT")
            except BaseException:
                con.execute("ROLLBACK")
                if made:
                    with contextlib.suppress(OSError):
                        out.unlink()
                raise
            if vacuum:
                con.execute("VACUUM")                     # 消した記録の名残を、ファイルからも消す
        return len(rows)


def verify_chain(logs, anchors=()):
    """複数のファイル（archive で分けたもの）を、つながりも含めて確かめる。(件数, 問題のリスト)"""
    anchors = list(anchors)
    want = {i for i, _ in anchors}
    scans = sorted((log._scan(want) for log in logs), key=lambda s: (s["first"], s["last"]))
    many = len(scans) > 1
    bad = []
    for s in scans:
        bad += [("%s: " % s["log"].path.name if many else "") + b for b in s["bad"]]
    for a, b in zip(scans, scans[1:]):
        if a["last"] != b["first"] or a["hash"] != b["base"]:
            bad.append("%s（%d 番まで）と %s（%d 番から）がつながらない" % (a["log"].path.name, a["last"], b["log"].path.name, b["first"] + 1))
    if any(s["stopped"] for s in scans):
        return sum(s["n"] for s in scans), bad
    first, last, seen = scans[0]["first"], scans[-1]["last"], {}
    for s in scans:
        seen.update(s["seen"])
    over = [i for i, _ in anchors if i > last]
    if over:
        bad.append("%d 番より後が消されている（控えには %d 番まである）" % (last, max(over)))
    for i, h in anchors:
        if first <= i <= last and seen.get(i) != h:
            bad.append("%d 番が、控えた時点と違う" % i)    # 控えより前の範囲は、保管したファイルのほうで確かめる
    return sum(s["n"] for s in scans), bad


def day(s, plus=0):
    try:
        return (dt.date.fromisoformat(str(s)[:10]) + dt.timedelta(days=plus)).isoformat()
    except ValueError:
        raise HashLogError("日付は 2026-12-23 の形で指定してください: %s" % s) from None


_CTRL = re.compile("[\x00-\x1f\x7f-\x9f؜‎‏  ‪-‮⁦-⁩\ud800-\udfff]")


def _show(v):
    """端末に出すときに、改行や制御文字を見える形にする（偽の行や色付けを書き込まれないように）"""
    return _CTRL.sub(lambda m: "\\x%02x" % ord(m.group()) if ord(m.group()) < 0x100 else "\\u%04x" % ord(m.group()), str(v))


_FORMULA = re.compile(r"^(?:[\s　]*[=+\-@＝＋－＠]|[\t\r])")


def _cell(v):
    # 表計算ソフトで開いたときに、値が数式として動かないようにする
    return "'" + v if isinstance(v, str) and _FORMULA.match(v) else v


def write_csv(rows, f):
    """記録を CSV で f に書く。件数を返す"""
    w = csv.writer(f, lineterminator="\r\n")
    w.writerow(["番号", "日時", "利用者", "操作", "対象", "詳細", "接続元"])
    n = 0
    for r in rows:
        w.writerow([r["id"], r["at"][:19].replace("T", " ")] + [_cell(r[c]) for c in ("actor", "action", "target")]
                   + [_cell("" if r["detail"] == "{}" else r["detail"]), _cell(r["ip"])])
        n += 1
    return n


def to_csv(rows):
    f = io.StringIO()
    write_csv(rows, f)
    return f.getvalue()


def write_jsonl(rows, f):
    """記録を JSON Lines（1行に1件）で f に書く。件数を返す"""
    n = 0
    for r in rows:
        r = dict(r)
        with contextlib.suppress(ValueError):
            r["detail"] = json.loads(r["detail"])
        f.write(json.dumps(r, ensure_ascii=False) + "\n")
        n += 1
    return n


def read_anchors(path):
    out = []
    for line in Path(path).read_text(encoding="utf-8-sig").splitlines():
        m = re.search(r"\b(\d+)\s+([0-9a-f]{64})\b", line)
        if m:
            out.append((int(m.group(1)), m.group(2)))
    if not out:
        raise HashLogError("控えの行が見つかりません: %s" % path)
    return out


def _detail(items):
    out = {}
    for s in items or ():
        k, sep, v = s.partition("=")
        if not sep or not k.strip():
            raise HashLogError("--detail は 項目=値 の形で指定してください: %s" % s)
        out[k.strip()] = v
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(prog="hashlog", description="書き換えや削除に気づける操作ログ",
                                 epilog="終了コード: 0 = 問題なし / 1 = 変更や削除が見つかった、または失敗 / 2 = 指定の間違い")
    ap.add_argument("--version", action="version", version="hashlog " + __version__)
    sub = ap.add_subparsers(dest="cmd", metavar="命令")

    def cmd(name, text, many=False):
        p = sub.add_parser(name, help=text, description=text)
        if many:
            p.add_argument("db", nargs="+", help="ログのファイル（SQLite）。archive で分けたファイルを並べると、つながりも確かめる")
        else:
            p.add_argument("db", help="ログのファイル（SQLite）")
        p.add_argument("--key-file", metavar="FILE", help="key を書いたファイル（環境変数 HASHLOG_KEY でも可）")
        return p

    p = sub.add_parser("newkey", help="key のファイルを作る", description="key のファイルを作る（すでにあれば何もしない）")
    p.add_argument("file")
    p = cmd("add", "1件記録する")
    p.add_argument("actor", help="誰が")
    p.add_argument("action", help="何をした")
    p.add_argument("target", nargs="?", default="", help="何に対して")
    p.add_argument("--ip", default="", help="接続元")
    p.add_argument("--detail", action="append", metavar="項目=値", help="詳細（何度でも指定できる）")
    p.add_argument("--tz", help="時差（ログを作るときだけ。既定 +09:00）")
    p = cmd("verify", "書き換えや削除がないか確かめる", many=True)
    p.add_argument("--anchor", metavar="FILE", help="checkpoint で控えたファイル。末尾の削除も見つけられる")
    p.add_argument("-q", "--quiet", action="store_true", help="問題がなければ何も出さない（cron 向け）")
    p = cmd("checkpoint", "今の最後の記録を控える（別の場所に保存する）")
    p.add_argument("-o", "--output", metavar="FILE", help="このファイルに追記する")
    p = cmd("info", "件数や期間などの概要を見る")
    for name, text in (("search", "探す"), ("export", "CSV や JSON Lines に書き出す")):
        p = cmd(name, text)
        p.add_argument("--actor", help="利用者（完全一致）")
        p.add_argument("--action", help="操作（一部でも可）")
        p.add_argument("--target", help="対象（一部でも可）")
        p.add_argument("--text", help="どこかに含まれる言葉")
        p.add_argument("--since", metavar="日付", help="この日から（例 2026-12-01）")
        p.add_argument("--until", metavar="日付", help="この日まで（その日を含む）")
        if name == "search":
            p.add_argument("--limit", type=int, default=30, help="件数（既定 30、0 で全部）")
            p.add_argument("--oldest", action="store_true", help="古い順に出す")
        else:
            p.add_argument("-o", "--output", required=True, metavar="FILE", help="書き出すファイル（- で画面に出す）")
            p.add_argument("--format", choices=("csv", "jsonl"), default="csv", help="形式（既定 csv）")
            p.add_argument("--encoding", default=None, help="文字コード（csv の既定 utf-8-sig。Excel 向けに cp932 も可）")
    p = cmd("archive", "古い記録を別ファイルに移す")
    p.add_argument("--before", required=True, metavar="日付", help="この日より前を移す")
    p.add_argument("-o", "--output", required=True, metavar="FILE")
    p.add_argument("--vacuum", action="store_true", help="移したあと、元のファイルからも名残を消す（VACUUM）")
    a = ap.parse_args(argv)
    if not a.cmd:
        ap.print_help()
        return 2
    for s in (sys.stdout, sys.stderr):
        if hasattr(s, "reconfigure"):
            with contextlib.suppress(Exception):
                s.reconfigure(errors="replace")
    try:
        return run(a)
    except HashLogError as e:
        print("[ NG ] %s" % e, file=sys.stderr)
        return 1
    except (OSError, sqlite3.Error, LookupError, ValueError) as e:
        print("[ NG ] %s: %s" % (type(e).__name__, e), file=sys.stderr)
        return 1


def _key(a):
    if a.key_file:
        if os.name == "posix" and os.stat(a.key_file).st_mode & 0o077:
            print("[注意] key のファイルを、ほかの人も読めます。chmod 600 %s をおすすめします" % a.key_file, file=sys.stderr)
        return load_key(a.key_file)
    return os.environ.get("HASHLOG_KEY") or None


def run(a):
    if a.cmd == "newkey":
        fd = os.open(a.file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_hex(32) + "\n")
        print("[ OK ] key を作りました: %s\n       なくすと検証できなくなります。ログとは別の場所にも控えてください" % a.file)
        return 0
    key = _key(a)
    if a.cmd == "add":
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            log = HashLog(a.db, key, tz=a.tz)
        if not key:
            print("[注意] key なしのログです。運用では --key-file を指定してください", file=sys.stderr)
        print("[ OK ] %d 番として記録しました" % log.write(a.actor, a.action, a.target, ip=a.ip, **_detail(a.detail)))
        return 0
    if a.cmd == "verify":
        logs = [HashLog(d, key, readonly=True) for d in a.db]
        n, bad = verify_chain(logs, read_anchors(a.anchor) if a.anchor else ())
        for b in bad:
            print("[ NG ] " + b)
        if not bad and not a.quiet:
            print("[ OK ] %s 件すべて、記録したときのままです%s" % (format(n, ","), "（%d ファイルのつながりも確認）" % len(logs) if len(logs) > 1 else ""))
            if not a.anchor:
                print("[情報] 末尾の記録だけが消された場合は、これだけでは気づけません。checkpoint の控えと --anchor を使ってください")
            if not key:
                print("[注意] key なしのログです。仕組みを知っている人なら、全体を作り直せます")
            for log in logs:
                if not log.guarded:
                    print("[注意] %s: うっかりの変更・削除を止めるトリガーがありません（書き込みで開くと作り直されます）" % log.path.name)
        return 1 if bad else 0
    log = HashLog(a.db, key, create=False, readonly=a.cmd != "archive")
    if a.cmd == "checkpoint":
        c = log.checkpoint()
        if not c:
            raise HashLogError("まだ記録がありません")
        line = "%s  %d %s" % ((c[2] or "")[:19].replace("T", " ") or "-", c[0], c[1])
        if a.output:
            with open(a.output, "a", encoding="utf-8") as f:
                f.write(line + "\n")
            print("[ OK ] 控えました: %s" % a.output)
        else:
            print(line)
        return 0
    if a.cmd == "info":
        i = log.info()
        print("ファイル    %s（%s バイト）" % (i["path"], format(i["size"], ",")))
        print("方式        %s / 時差 %s" % ("HMAC-SHA256（key あり）" if i["mode"] == "hmac" else "SHA-256（key なし）", i["tz"]))
        if i["count"]:
            print("記録        %s 件（%d 番 〜 %d 番）" % (format(i["count"], ","), i["first_id"], i["last_id"]))
            print("期間        %s 〜 %s" % (i["first_at"][:19].replace("T", " "), i["last_at"][:19].replace("T", " ")))
        else:
            print("記録        0 件")
        if i["archived_until"]:
            print("保管済み    %d 番まで（別ファイルに移しました）" % i["archived_until"])
        print("保護        %s" % ("トリガーあり" if i["guarded"] else "トリガーなし"))
        return 0
    if a.cmd == "archive":
        print("[ OK ] %d 件を移しました: %s" % (log.archive(a.before, a.output, vacuum=a.vacuum), a.output))
        return 0
    q = (a.actor, a.action, a.target, a.text, a.since, a.until)
    if a.cmd == "export":
        rows = log.iter_rows(*q)
        enc = a.encoding or ("utf-8-sig" if a.format == "csv" else "utf-8")
        writer = write_csv if a.format == "csv" else write_jsonl
        if a.output == "-":
            if hasattr(sys.stdout, "buffer"):
                sys.stdout.flush()
                out = io.TextIOWrapper(sys.stdout.buffer, encoding=enc, errors="replace", newline="")
                n = writer(rows, out)
                out.flush()
                out.detach()
            else:
                n = writer(rows, sys.stdout)
            print("[ OK ] %d 件を書き出しました" % n, file=sys.stderr)
        else:
            with open(a.output, "w", encoding=enc, errors="replace", newline="") as f:
                n = writer(rows, f)
            print("[ OK ] %d 件を書き出しました: %s" % (n, a.output))
        return 0
    rows = log.search(*q, limit=a.limit, newest=not a.oldest)
    for r in rows:
        print("%6d  %s  %s  %s  %s%s%s" % (r["id"], r["at"][:19].replace("T", " "), _show(r["actor"]), _show(r["action"]), _show(r["target"]),
                                          "" if r["detail"] == "{}" else "  " + _show(r["detail"]), "  [" + _show(r["ip"]) + "]" if r["ip"] else ""))
    print("%d 件" % len(rows))
    return 0


if __name__ == "__main__":
    sys.exit(main())
