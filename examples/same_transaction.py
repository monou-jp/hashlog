"""業務データの更新と、操作ログを同時に確定させる

    python examples/same_transaction.py

業務の表と hashlog を同じ SQLite ファイルに置き、write(con=...) に業務の接続を渡します。
commit すれば両方が残り、rollback すれば両方が消えるので、
「更新されたのに記録がない」「記録だけあって更新されていない」が起きません。
"""
import secrets
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from hashlog import HashLog  # noqa: E402

db = Path(tempfile.mkdtemp(prefix="hashlog-")) / "app.db"
log = HashLog(db, key=secrets.token_hex(32))         # 業務データと「同じファイル」を指定する

con = sqlite3.connect(str(db))
con.execute("CREATE TABLE patients(id TEXT PRIMARY KEY, name TEXT)")
con.execute("INSERT INTO patients VALUES('00123', '山田 太郎')")
con.commit()


def rename(user, pid, name):
    try:
        old = con.execute("SELECT name FROM patients WHERE id=?", (pid,)).fetchone()[0]
        con.execute("UPDATE patients SET name=? WHERE id=?", (name, pid))
        log.write(user, "氏名を変更", "患者 " + pid, con=con, 変更前=old, 変更後=name)
        if not name.strip():
            raise ValueError("名前が空です")
        con.commit()                                 # 更新と記録が、同時に確定する
        print("[ OK ]", user, "が", name, "に変更")
    except Exception as e:
        con.rollback()                               # 更新も記録も、両方取り消される
        print("[取消]", e)


rename("tanaka", "00123", "山田 太朗")
rename("tanaka", "00123", " ")
print("記録:", [(r["id"], r["actor"], r["action"], r["detail"]) for r in log.search(newest=False)])
print("確認:", log.verify())
con.close()
