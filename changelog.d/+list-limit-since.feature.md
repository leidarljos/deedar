`deedar list` takes `--limit N` and `--since ID`.
`--limit` keeps the first N deeds after the other filters.
`--since` keeps the deeds after one accession.
A unique prefix of one accession names it.
Both flags combine with `--kind`, `--agent` and `--text`.
An unknown or ambiguous id is refused with the same line `get` prints.
A limit that is not a whole number of 1 or more is refused.
A tombstoned accession is refused the same way `get` refuses it.
