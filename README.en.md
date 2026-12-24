# hashlog

> A tamper-evident audit log in a single Python file

hashlog records "who did what to which record, when" in SQLite. Each entry carries an HMAC-SHA256 value computed from its own content and the previous entry's value, forming a hash chain. Later edits, insertions, reordering or deletions are reported with the entry number. Deleting the newest entries is detected by comparing against checkpoints kept elsewhere.

- Python 3.7+, standard library only, one file (`hashlog.py`)
- Works as a library and as a command-line tool
- Can share a transaction with your application's own SQLite writes
- Search, CSV export safe against spreadsheet formula injection, JSON Lines export
- Archive old entries to separate files while keeping the chain verifiable

The user interface and documentation are in Japanese. Full guide: https://monou-jp.github.io/hashlog/guide.html

## Quick start

```sh
python3 -m pip install git+https://github.com/monou-jp/hashlog

hashlog newkey ~/hashlog.key
hashlog add audit.db alice viewed "patient 00123" --key-file ~/hashlog.key
hashlog checkpoint audit.db --key-file ~/hashlog.key -o anchor.txt
hashlog verify audit.db --key-file ~/hashlog.key --anchor anchor.txt
```

```python
from hashlog import HashLog

log = HashLog("audit.db", key_file="/etc/hashlog/hashlog.key")
log.write("alice", "viewed", "patient 00123", ip="192.0.2.10", screen="detail")
count, problems = log.verify()        # problems == [] when nothing was changed
```

Timestamps default to JST (+09:00). Pass `tz="UTC"` (or `--tz UTC`) when creating a log to use another offset.

## What it does not do

hashlog *detects* tampering; it does not *prevent* it. Someone who can both write the database and read the key can rebuild the log; keep the key and the checkpoints out of reach of the people who administer the log.

## License

BSD 3-Clause
