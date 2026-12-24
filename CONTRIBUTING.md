# 開発に参加する

不具合の報告、使ってみた感想、改善の提案を歓迎します。

## Issue

- 不具合: 版（`hashlog --version`）、Python の版、OS、再現の手順、期待した動きと実際の動きを書いてください。
- セキュリティ上の問題は Issue に書かず、[SECURITY.md](SECURITY.md) の手順で知らせてください。

## Pull Request

1. フォークして、ブランチを作ります。
2. 変更とテストを書きます。
3. テストを動かします。

   ```sh
   python3 -m unittest discover -s tests
   ```

4. 変更点を [CHANGELOG.md](CHANGELOG.md) に書き、Pull Request を作ります。

## 方針

- **1ファイル・標準ライブラリだけ**で動くことを保ちます。依存を増やす変更は受け付けにくいです。
- Python 3.7 でも動くように書きます（`:=` や `match`、新しい型ヒントの書き方は使わない）。
- **記録済みのログとの互換性**を壊さないでください。hash の計算方法や表の形を変えると、これまでのログが確かめられなくなります。
- 利用者に見える文言は日本語で、短く、平易に書きます。
- 静的解析は `ruff check hashlog.py tests examples` で行っています（設定は `pyproject.toml`）。
