# Upgrade databases of past releases

`../releases/<version>.sql` is a database written by the code of that release tag, through that
release's own store API and its cheap test KDF parameters. `../../upgrade_databases.rs` opens
each one with the current code and checks that nothing changed. Never regenerate a file to make
that test pass.

| File                | Tag           | Schema | Generator      | Holds |
| ------------------- | ------------- | ------ | -------------- | ----- |
| `0.1.0.sql`         | `v0.1.0`      | 4      | `schema_4_5.rs` | variables |
| `0.2.0.sql`         | `v0.2.0`      | 5      | `schema_4_5.rs` | variables |
| `0.3.0.sql`         | `v0.3.0`      | 6      | `schema_6.rs`   | variables, one switched off, one with an expiry |
| `0.4.0.sql`         | `v0.4.0`      | 7      | `schema_7.rs`   | the same, plus a Multiline and a File value |

0.4.1 has the schema of 0.4.0 and needs no file. `../v1.sql` to `../v4.sql` are older
fixtures with their own tests (`tests/fixture.rs`); `v4.sql` has no variables of this kind.

All files share the passphrase `seraf upgrade fixture passphrase`, three scopes (global,
repository `web-app`, environment `web-app/production`), plain and secured variables, and one
variable with two versions. Every value starts with `made-up`.

## Making one

`run.sh` does all of it: it adds a throwaway git worktree of the tag, copies the generator and
`dump.rs` into the worktree's `crates/seraf-store/tests/` as `gen_release_db.rs` and
`gen_release_db/dump.rs`, runs the generator offline (`cargo test --offline --locked ... --ignored`)
and removes the worktree again. Nothing is ever changed in the tag's own source.

```sh
cd crates/seraf-store/tests/fixtures/generators
WORK_ROOT=/some/scratch/dir ./run.sh v0.3.0 schema_6 ../releases/0.3.0.sql
```

The generator writes the finished database as a SQL script (`dump.rs`): the schema exactly as the
release created it, one `INSERT` per row, then `PRAGMA application_id` and `user_version`. The
rows carry real creation times and random salts and keys, so a regenerated file differs from the
committed one; that is expected.

The files here were made on the toolchain pinned by `rust-toolchain.toml`, which every tag so far
shares, with `--offline --locked` from the locally cached crates.

## Adding the next release

1. Pick the generator whose API the release has (copy the newest one to a new `schema_N.rs` if the
   store API moved on, and change only what the release no longer accepts).
2. `./run.sh vX.Y.Z schema_N ../releases/X.Y.Z.sql`.
3. Add a `Release` to `RELEASES` in `tests/upgrade_databases.rs` with its tag, file, schema and the
   variables it holds (add a `Var` for anything new), and raise `CURRENT_SCHEMA` if a migration was
   added since.
4. Release-specific checks go next to the loop in that test.
