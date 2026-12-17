# keylo-recover

Opens a Keylo backup (`.keylo`) without Keylo. It's one Python file, written from the
[published format](https://keylo.dev/docs/reference/backup-format/), and shares no code with Keylo.

```bash
python -m pip install cryptography
python keylo_recover.py my-backup.keylo                       # what's inside, no values
python keylo_recover.py my-backup.keylo --show "work/github"  # one secret, with its values
python keylo_recover.py my-backup.keylo --json all.json       # everything, as PLAIN TEXT
```

`sample.keylo` is a backup of made-up secrets to try it on. Its password is
`correct horse battery staple`.

CI opens that file, and a backup written by the current code, on every pull request
(`test_keylo_recover.py`).
