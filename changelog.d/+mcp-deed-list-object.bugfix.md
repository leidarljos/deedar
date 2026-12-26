`deedar_list` and `deedar_trail` answer with an object, and the rows are
under `deeds`.
rmcp 3.16 drops a bare array, and its output schema, for a client on an
MCP version before 2026-07-28.
A client that read the array reads `deeds` now.
`deedar_current` publishes its output schema to those clients too.
