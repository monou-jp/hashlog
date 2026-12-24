#!/bin/sh
# 毎日の確認と控え（cron や systemd から呼ぶ）
#
#   HASHLOG_DB=/srv/app/audit.db HASHLOG_KEY_FILE=/etc/hashlog/hashlog.key \
#   HASHLOG_ANCHOR=/var/lib/hashlog/anchor.txt HASHLOG_MAIL=admin@example.com \
#   sh hashlog-daily.sh
#
# 1. 控えと照らして、変更や削除がないか確かめる
# 2. 問題があれば、メールで知らせる（mail コマンドがあれば）
# 3. 今の最後の記録を、控えに追記する
# 4. HASHLOG_ANCHOR_COPY があれば、控えをそこにも写す（ログと同じ人が触れない場所に）
set -u
HASHLOG=${HASHLOG:-hashlog}                      # pip で入れていなければ "python3 /path/to/hashlog.py"
: "${HASHLOG_DB:?HASHLOG_DB を指定してください}"
: "${HASHLOG_KEY_FILE:?HASHLOG_KEY_FILE を指定してください}"
: "${HASHLOG_ANCHOR:?HASHLOG_ANCHOR を指定してください}"

anchor_opt=""
[ -s "$HASHLOG_ANCHOR" ] && anchor_opt="--anchor $HASHLOG_ANCHOR"

# shellcheck disable=SC2086
if ! result=$($HASHLOG verify "$HASHLOG_DB" --key-file "$HASHLOG_KEY_FILE" $anchor_opt -q 2>&1); then
    echo "$result" >&2
    if [ -n "${HASHLOG_MAIL:-}" ] && command -v mail >/dev/null 2>&1; then
        echo "$result" | mail -s "[hashlog] 操作ログに問題があります: $(hostname)" "$HASHLOG_MAIL"
    fi
    exit 1                                       # 問題があるときは、控えを進めない
fi

$HASHLOG checkpoint "$HASHLOG_DB" --key-file "$HASHLOG_KEY_FILE" -o "$HASHLOG_ANCHOR" >/dev/null || exit 1
if [ -n "${HASHLOG_ANCHOR_COPY:-}" ]; then
    cp "$HASHLOG_ANCHOR" "$HASHLOG_ANCHOR_COPY"  # 例: scp で別サーバへ、などに置き換えてもよい
fi
