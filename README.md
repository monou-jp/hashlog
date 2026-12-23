# hashlog

> 書き換えや削除に気づける操作ログ

[![License: BSD 3-Clause](https://img.shields.io/badge/License-BSD%203--Clause-blue.svg)](LICENSE) ![Python 3.7+](https://img.shields.io/badge/Python-3.7%2B-blue.svg) ![依存](https://img.shields.io/badge/dependencies-none-green.svg) ![1ファイル](https://img.shields.io/badge/single--file-yes-green.svg)

「誰がいつ患者情報を見たか」を記録していても、その記録自体を書き換えられたら意味がありません。hashlog は、1件ごとに前の記録とつながる値を付け、途中の変更や削除を後から見つけられるようにします。

![書き換えられた記録を見つける](docs/img/verify.png)

画像つきのマニュアル: [https://monou-jp.github.io/hashlog/](https://monou-jp.github.io/hashlog/)

## こんなときに

- 業務システムに、閲覧や変更の記録を付けたい
- 「ログは改ざんできないのか」と聞かれて困った
- 監査や問い合わせのときに、特定の利用者の操作を取り出したい
- 何年分もの記録を、つながりを保ったまま整理したい

## 使い方の流れ

![使い方の流れ](docs/img/flow.svg)

## 用意するもの

- Python 3.7 以上
- `hashlog.py` の1ファイル（追加のライブラリは不要）

```
curl -O https://raw.githubusercontent.com/monou-jp/hashlog/main/hashlog.py
```

コマンドとして入れることもできます。入れたあとは `hashlog` だけで呼び出せます。

```
python -m pip install git+https://github.com/monou-jp/hashlog
```

## 機能

| 機能 | 内容 |
|---|---|
| 変更に気づける | どの項目を1文字変えても、その番号を示して知らせる |
| 削除に気づける | 途中が抜ければ番号で、末尾が消されれば控えとの照合で見つける |
| 作り直しも防ぐ | 合言葉（key）を知らない人は、つじつまの合う記録を作れない |
| 業務の更新と一緒に確定 | 同じ DB に置けば、「更新だけされて記録がない」が起きない |
| 検索と CSV | 利用者・操作・対象・期間で絞り込み。表計算ソフトで数式が動かない形で出す |
| 古い記録の整理 | 別ファイルに移しても、つながりを保って確認できる |

## コマンド

| コマンド | 内容 |
|---|---|
| `python3 hashlog.py newkey ~/hashlog.key` | 合言葉のファイルを作る |
| `python3 hashlog.py verify audit.db --key-file ~/hashlog.key` | 変更や削除がないか確かめる |
| `python3 hashlog.py checkpoint audit.db --key-file ~/hashlog.key -o 控え.txt` | 今の最後の記録を控える |
| `python3 hashlog.py verify audit.db --key-file ~/hashlog.key --anchor 控え.txt` | 末尾の削除も確かめる |
| `python3 hashlog.py search audit.db --key-file ~/hashlog.key --target 00123 --since 2026-12-01` | 探す |
| `python3 hashlog.py export audit.db --key-file ~/hashlog.key -o 操作ログ.csv` | CSV に書き出す |
| `python3 hashlog.py archive audit.db --key-file ~/hashlog.key --before 2026-01-01 -o audit-2025.db` | 古い記録を移す |

すべての指定は `python hashlog.py --help` で確認できます。

## 画面の例

### 問題がないとき

![問題がないとき](docs/img/ok.png)

### 探す

![探す](docs/img/search.png)

## プログラムから使う

```python
from hashlog import HashLog

log = HashLog("audit.db", key=open("/home/you/hashlog.key").read())
log.write("tanaka", "患者情報を閲覧", "患者 00123", ip="192.0.2.10", 画面="詳細")
```

業務データと同じ DB に置くと、同じトランザクションに入れられます。

```python
con = sqlite3.connect("app.db")
con.execute("UPDATE patients SET name=? WHERE id=?", (name, pid))
log.write("tanaka", "氏名を変更", "患者 00123", con=con)
con.commit()                       # 更新と記録が、同時に確定する
```

## 毎日確かめる（cron）

```
10 3 * * * cd ~/app && python3 hashlog.py verify audit.db --key-file ~/hashlog.key --anchor ~/anchor.txt -q
15 3 * * * cd ~/app && python3 hashlog.py checkpoint audit.db --key-file ~/hashlog.key -o ~/anchor.txt > /dev/null
```

控えのファイルは、できればメールや別のサーバなど、**ログと同じ人が触れない場所**にも残してください。

## 注意点

- **書き換えを「防ぐ」ものではなく、「気づく」ためのものです。** サーバの管理者権限があり、合言葉も読める人なら、記録を作り直せます。
- 末尾だけが消された場合は、checkpoint の控えがないと気づけません。
- 合言葉をなくすと、検証できなくなります。ログとは別の場所に控えてください。
- パスワードや診療内容など、記録に残す必要のない情報は書かないでください。消せない前提の記録です。
- 保存期間や記録すべき項目は、法令・ガイドラインと、導入先の決まりを確認してください。
- 日時はサーバの時計です。時計が正しく合っているかも確かめてください。

## 終了コード

0 = 問題なし / 1 = 変更や削除が見つかった、または失敗 / 2 = 指定の間違い

## テスト

```
python -m unittest discover -s tests
```

## ライセンス

[BSD 3-Clause License](LICENSE)

制作: [門王](https://monou.jp)
