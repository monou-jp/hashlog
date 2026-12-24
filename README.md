# hashlog

> 書き換えや削除に気づける操作ログ

[![test](https://github.com/monou-jp/hashlog/actions/workflows/test.yml/badge.svg)](https://github.com/monou-jp/hashlog/actions/workflows/test.yml)
[![License: BSD 3-Clause](https://img.shields.io/badge/License-BSD%203--Clause-blue.svg)](LICENSE)
![Python 3.7+](https://img.shields.io/badge/Python-3.7%2B-blue.svg)
![依存なし](https://img.shields.io/badge/dependencies-none-green.svg)
![1ファイル](https://img.shields.io/badge/single--file-yes-green.svg)

「誰がいつ患者情報を見たか」を記録していても、その記録自体を書き換えられたら意味がありません。hashlog は、1件ごとに前の記録とつながる値を付け、途中の変更や削除を後から番号で見つけられるようにします。

![書き換えと削除を見つける](docs/img/verify.png)

- **サイト**: https://monou-jp.github.io/hashlog/
- **使い方ガイド**: https://monou-jp.github.io/hashlog/guide.html
- English summary: [README.en.md](README.en.md)

## こんなときに

- 業務システムに、閲覧や変更の記録を付けたい
- 「ログは改ざんできないのか」と聞かれて困った
- 監査や問い合わせのときに、特定の利用者の操作を取り出したい
- 何年分もの記録を、つながりを保ったまま整理したい

## 仕組み

![仕組み](docs/img/how-it-works.svg)

1件記録するたびに、その内容と**ひとつ前の記録の値**から新しい値（HMAC-SHA256）を計算して一緒に保存します。途中を1文字変えても、1件消しても計算が合わなくなり、その番号がわかります。合言葉（key）を知らない人は、全体を計算し直してつじつまを合わせることもできません。末尾の削除は、別の場所に残した控え（checkpoint）と照らして見つけます。

## 5分で試す

Python 3.7 以上があれば、ファイルを1つ置くだけです（追加のライブラリは不要）。

```sh
curl -O https://raw.githubusercontent.com/monou-jp/hashlog/main/hashlog.py
```

コマンドとして入れることもできます。入れたあとは `hashlog` だけで呼び出せます（以下の `hashlog` は `python3 hashlog.py` と同じです）。

```sh
python3 -m pip install git+https://github.com/monou-jp/hashlog
```

```sh
hashlog newkey ~/hashlog.key                                                   # 合言葉を作る
hashlog add audit.db tanaka 患者情報を閲覧 "患者 00123" --key-file ~/hashlog.key   # 記録する
hashlog checkpoint audit.db --key-file ~/hashlog.key -o anchor.txt             # 控えを取る
hashlog verify audit.db --key-file ~/hashlog.key --anchor anchor.txt           # 確かめる
hashlog search audit.db --key-file ~/hashlog.key --target 00123                # 探す
```

書き換えを見つけるところまで一度に試すなら:

```sh
git clone https://github.com/monou-jp/hashlog.git && cd hashlog
python3 examples/quickstart.py
```

## プログラムから使う

```python
from hashlog import HashLog

log = HashLog("audit.db", key_file="/etc/hashlog/hashlog.key")
log.write("tanaka", "患者情報を閲覧", "患者 00123", ip="192.0.2.10", 画面="詳細")

count, problems = log.verify()
```

業務データと**同じ SQLite ファイル**にログを置くと、業務の更新と同じトランザクションに入れられます。

```python
log = HashLog("app.db", key_file="/etc/hashlog/hashlog.key")   # 業務データと同じファイル
con = sqlite3.connect("app.db")
con.execute("UPDATE patients SET name=? WHERE id=?", (name, pid))
log.write("tanaka", "氏名を変更", "患者 00123", con=con)
con.commit()                                                  # 更新と記録が、同時に確定する
```

API の一覧、Flask・Django への組み込み例は[使い方ガイド](https://monou-jp.github.io/hashlog/guide.html#python)にあります。

## 機能

| 機能 | 内容 |
|---|---|
| 変更に気づける | どの項目を1文字変えても、その番号を示して知らせる |
| 削除に気づける | 途中が抜ければ番号で、末尾が消されれば控えとの照合で見つける |
| 作り直しも防ぐ | 合言葉（key）を知らない人は、つじつまの合う記録を作れない |
| 業務の更新と一緒に確定 | 同じ DB に置けば、「更新だけされて記録がない」が起きない |
| 検索と書き出し | 利用者・操作・対象・期間で絞り込み。CSV（数式が動かない形）と JSON Lines |
| 安全な表示 | 改行や制御文字を見える形にして出すので、偽の行を書き込まれない |
| 古い記録の整理 | 別ファイルに移しても、つながりを保ってまとめて確かめられる |
| 読み取り専用 | 監査用のコピーを、書き換えずに確かめられる |

## コマンド

| コマンド | 内容 |
|---|---|
| `hashlog newkey FILE` | 合言葉のファイルを作る |
| `hashlog add DB 誰が 何をした [対象]` | 1件記録する（`--ip`, `--detail 項目=値`） |
| `hashlog verify DB [DB ...]` | 変更や削除がないか確かめる（`--anchor`, `-q`） |
| `hashlog checkpoint DB -o FILE` | 今の最後の記録を控える |
| `hashlog info DB` | 件数・期間などの概要 |
| `hashlog search DB` | 探す（`--actor`, `--action`, `--target`, `--text`, `--since`, `--until`） |
| `hashlog export DB -o FILE` | CSV / JSON Lines に書き出す（`--format`, `--encoding`） |
| `hashlog archive DB --before 日付 -o FILE` | 古い記録を別ファイルに移す |

すべてのコマンドで `--key-file`（または環境変数 `HASHLOG_KEY`）を指定します。詳しくは `hashlog 命令 --help` を見てください。

終了コード: `0` = 問題なし / `1` = 変更や削除が見つかった、または失敗 / `2` = 指定の間違い

## 毎日確かめる

[examples/](examples/) に、cron・systemd・Windows タスク スケジューラ用の例があります。

```
10 3 * * * hashlog verify /srv/app/audit.db --key-file /etc/hashlog/hashlog.key --anchor /var/lib/hashlog/anchor.txt -q && hashlog checkpoint /srv/app/audit.db --key-file /etc/hashlog/hashlog.key -o /var/lib/hashlog/anchor.txt > /dev/null
```

控えのファイルは、メールや別のサーバなど、**ログと同じ人が触れない場所**にも残してください。

## 注意点

- **書き換えを「防ぐ」ものではなく、「気づく」ためのものです。** サーバの管理者権限があり、合言葉も読める人なら、記録を作り直せます。
- 末尾だけが消された場合は、checkpoint の控えがないと気づけません。
- 合言葉をなくすと、検証できなくなります。ログとは別の場所に控えてください。
- パスワードや診療内容など、記録に残す必要のない情報は書かないでください。消せない前提の記録です。
- 保存期間や記録すべき項目は、法令・ガイドラインと、導入先の決まりを確認してください。
- 日時はサーバの時計です。時計が正しく合っているかも確かめてください。

## ファイル構成

```
hashlog.py          本体（これ1つで動く）
tests/              テスト（標準ライブラリの unittest）
examples/           試すためのスクリプト、cron・systemd・Windows 用の例
docs/               GitHub Pages のサイト（index.html, guide.html）
```

## 開発

```sh
python3 -m unittest discover -s tests
```

不具合の報告や提案は [Issues](https://github.com/monou-jp/hashlog/issues) へ。詳しくは [CONTRIBUTING.md](CONTRIBUTING.md)、セキュリティ上の問題は [SECURITY.md](SECURITY.md) を見てください。変更点は [CHANGELOG.md](CHANGELOG.md) にあります。

## ライセンス

[BSD 3-Clause License](LICENSE)

制作: [門王](https://monou.jp)
