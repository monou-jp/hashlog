"""hashlog を5分で試す

    python examples/quickstart.py

作業用のフォルダに key とログを作り、記録 → 確かめる → 消す・書き換える → 見つける、までを順に行います。
"""
import secrets
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from hashlog import HashLog  # noqa: E402

work = Path(tempfile.mkdtemp(prefix="hashlog-"))
key_file = work / "hashlog.key"
key_file.write_text(secrets.token_hex(32))           # 本番では `hashlog newkey` で作り、ログとは別の場所に置く

log = HashLog(work / "audit.db", key_file=key_file)
log.write("tanaka", "患者情報を閲覧", "患者 00123", ip="192.0.2.10", 画面="詳細")
log.write("suzuki", "氏名を変更", "患者 00123", ip="192.0.2.11", 変更前="山田 太郎", 変更後="山田 太朗")
log.write("sato", "帳票を印刷", "患者 00123", ip="192.0.2.12", 部数=1)
anchor = log.checkpoint()                            # 最後の記録の控え（本番では別の場所へ）

print("1. 記録した直後:", log.verify())


def tamper(sql):
    """管理者権限のある人が、DB を直接いじったとする（うっかり防止のトリガーは外せてしまう）"""
    con = sqlite3.connect(str(work / "audit.db"))
    con.executescript("DROP TRIGGER IF EXISTS hashlog_no_update; DROP TRIGGER IF EXISTS hashlog_no_delete;" + sql)
    con.close()


tamper("DELETE FROM hashlog WHERE id=3")             # 最後の記録を消す
print("2. 末尾を消したあと（控えなし）:", log.verify(), "← これだけでは気づけない")
print("3. 末尾を消したあと（控えあり）:", log.verify([anchor[:2]]))

tamper("UPDATE hashlog SET actor='tanaka' WHERE id=2")   # 変更した人を、別の人に書き換える
print("4. 書き換えたあと:", log.verify())

print("\n作ったファイル:", work)
