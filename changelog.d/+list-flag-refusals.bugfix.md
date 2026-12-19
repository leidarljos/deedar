`deedar list` refuses a blank `--since` with a line that names the
flag.
It refuses a repeated `--limit` or `--since` the same way.
A `--limit` too large for the platform is now called too large and not
a bad number.
`deedar get --help` says that `get` refuses a prefix and names the
match.
At a path with no store, `deedar list` refuses a bad flag as it does
at a store, and prints no note.
