# status

a plain status note for vyvenita.com, kept on a different host from the site itself, so there is still somewhere to look on a day the site won't open.

the note is two small files in `docs/`: `index.html` (the page) and `note.json` (the same note, signed). no script, no font, no picture, no cookie, no tracker.

## checking a note

every note is signed with an ed25519 key. the public half is `status-key.pub.pem` in this repo. to check that a note is whole and came from the holder of that key:

```
node tools/status-note.mjs verify --pub=status-key.pub.pem --dir=docs
```

the signature shows who wrote the note. it does not show that the note is right.

## writing a note

```
node tools/status-note.mjs write --key=<the private key> --site="vyvenita.com" --state=ok --text="everything is working." --out=docs
```

`--state` is `ok`, `partial` or `down`. `--next="..."` says when the next note comes. the private key is never kept in this repo.

## what this is not

it does not watch the site or change by itself. a person writes each note.
