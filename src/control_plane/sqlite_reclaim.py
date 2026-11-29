"""Offline preparation of a compacted Control Plane SQLite candidate (T1 S2).

Opt-in maintenance: preflight an existing Control Plane SQLite file and, only on
the operator's explicit action, prepare a compacted, validated auto_vacuum
INCREMENTAL (mode 2) candidate copy via mode=ro VACUUM INTO (stdlib sqlite3,
sqlite.org/lang_vacuum.html). Never stops services or replaces the original,
never promotes or deploys, never runs shell commands; promotion stays manual
(doc/sqlite-space-reclaim.md). Preflight is metadata-only (no integrity or scan
calls, safe for huge installs); the staged output is reserved atomically as an
empty POSIX-0600 file before any content byte exists. Output reports sizes and
pragma facts only; rows, credential material and payloads are never printed."""

import argparse
import hashlib
import os
import shutil
import sqlite3
import stat
import sys
import tempfile
from contextlib import closing
from pathlib import Path

PROG = "python -m src.control_plane.sqlite_reclaim"
DOCS_PATH = "doc/sqlite-space-reclaim.md"
# Conservative pre-write capacity plan: one fixed headroom factor over the
# source file size instead of a page-size formula.
RECLAIM_HEADROOM_FACTOR = 1.5

META_TABLE = "schema_meta"
AUTH_SCHEMA_TABLE = "dvb_auth_schema"
NONCES_TABLE = "worker_nonces"
NONCE_STATE_TABLE = "worker_nonce_state"
SUPPORTED_SCHEMA_VERSIONS = frozenset({1})
SIDE_SUFFIXES = ("-wal", "-shm", "-journal")
STAGING_PREFIX = ".sqlite-reclaim-staging-"
OFFLINE_INSTRUCTIONS = (
    "stop every Control Plane process and follow doc/sqlite-space-reclaim.md;"
    " sidecar files are never removed by this tool"
)
WAL_INSTRUCTIONS = (
    "no safe offline proof exists for this WAL lifecycle: stop every Control"
    " Plane process, then checkpoint the WAL (PRAGMA wal_checkpoint(TRUNCATE))"
    " and switch the file to journal_mode=DELETE from one temporary writable"
    " connection before retrying; sidecar files are never removed by this tool"
)


class ReclaimError(Exception):
    """User-readable failure printed without payload or secret material."""


def _open_readonly(path):
    """Open an existing SQLite file strictly read-only (uri mode=ro)."""
    return sqlite3.connect(Path(os.path.abspath(path)).as_uri() + "?mode=ro", uri=True)



def _sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _integrity_problems(connection, label):
    lines = [str(row[0]) for row in connection.execute("PRAGMA integrity_check")]
    return [] if lines == ["ok"] else [f"{label} integrity_check failed ({lines[0]})"]


def _read_identity(connection):
    """Read the strong Control Plane identity markers of an open connection."""
    tables = tuple(sorted(
        row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
    ))
    identity = {"tables": tables, "schema_version": None, "auth_schema_major": None}
    missing = [name for name in (META_TABLE, AUTH_SCHEMA_TABLE) if name not in tables]
    if missing:
        return identity, [f"missing {' and '.join(missing)} marker table(s): file is not a Control Plane SQLite database"]
    problems = []
    version_rows = [row[0] for row in connection.execute(f"SELECT value FROM {META_TABLE} WHERE key='schema_version'")]
    if len(version_rows) == 1:
        try:
            identity["schema_version"] = int(str(version_rows[0]).strip())
        except (TypeError, ValueError):
            pass
        if identity["schema_version"] not in SUPPORTED_SCHEMA_VERSIONS:
            problems.append(f"unsupported Control Plane schema_version {version_rows[0]!r}; supported: 1")
    else:
        problems.append("schema_meta has no unique schema_version row; not a supported Control Plane database")
    major_rows = [row[0] for row in connection.execute(f"SELECT major FROM {AUTH_SCHEMA_TABLE}")]
    if major_rows == [2]:
        identity["auth_schema_major"] = major_rows[0]
    else:
        problems.append(f"unexpected {AUTH_SCHEMA_TABLE} major values {major_rows!r}; supported value: 2")
    return identity, problems


def _meta_rows(connection, identity):
    """Identity metadata rows compared between source and candidate (in memory only)."""
    return {
        table: tuple(tuple(row) for row in connection.execute(f'SELECT * FROM "{table}"'))
        for table in (META_TABLE, AUTH_SCHEMA_TABLE, NONCE_STATE_TABLE)
        if table in identity["tables"]
    }


def _source_facts(connection, facts):
    """Cheap preflight facts: identity markers and PRAGMAs only.

    No integrity_check and no table scans (payload, replay or metadata), so
    the metadata-only pass stays safe for very large live/idle installations;
    full content checks run only in prepare (_source_deep_problems).
    """
    facts["journal_mode"] = str(connection.execute("PRAGMA journal_mode").fetchone()[0])
    problems = (
        [f"source journal_mode is WAL: {WAL_INSTRUCTIONS}"]
        if facts["journal_mode"] == "wal" else []
    )
    identity, identity_problems = _read_identity(connection)
    facts["identity"] = identity
    facts["schema_version"] = identity.get("schema_version")
    facts["auth_schema_major"] = identity.get("auth_schema_major")
    problems.extend(identity_problems)
    for key in ("auto_vacuum", "page_size", "page_count", "freelist_count"):
        facts[key] = int(connection.execute(f"PRAGMA {key}").fetchone()[0])
    return problems


def _source_deep_problems(source, facts):
    """Full prepare-time validation: integrity_check, metadata and replay reads.

    Only after the offline ack, the cheap pass and the disk check; never preflight.
    """
    problems = []
    try:
        with closing(_open_readonly(source)) as connection:
            identity = facts["identity"]
            problems.extend(_integrity_problems(connection, "source"))
            facts["meta_rows"] = _meta_rows(connection, identity)
            facts["nonces_count"] = (
                int(connection.execute(f"SELECT COUNT(*) FROM {NONCES_TABLE}").fetchone()[0])
                if NONCES_TABLE in identity["tables"] else 0
            )
    except sqlite3.Error as error:
        problems.append(f"source full validation failed ({error})")
    return problems


def _sidecar_problems(source):
    """Refuse ambiguous hot sidecars; the tool never removes them."""
    found = []
    for suffix in SIDE_SUFFIXES:
        side_path = source + suffix
        if not os.path.lexists(side_path):
            continue
        size = os.lstat(side_path).st_size
        # An empty rollback journal cannot hold committed pages; anything else
        # (WAL, shared memory, journal bytes) can hide live data.
        if suffix == "-journal" and size == 0:
            continue
        found.append(f"{side_path} ({size} bytes)")
    if not found:
        return []
    return [
        "ambiguous hot SQLite sidecar file present: " + "; ".join(found)
        + "; a Control Plane process may still be running or recovery is unresolved; " + OFFLINE_INSTRUCTIONS
    ]

def _validate_source(source):
    """Metadata-only source validation (cheap); returns (facts, problems).

    No integrity_check, metadata reads or COUNT scans: safe on live/idle
    installations; prepare deepens this after its disk check.
    """
    facts = {"source": os.path.abspath(source)}
    if os.path.islink(source):
        return facts, [f"source is a symbolic link ({source}); pass the real database file"]
    try:
        status = os.lstat(source)
    except OSError as error:
        return facts, [f"source is not usable ({error.strerror})"]
    if not stat.S_ISREG(status.st_mode):
        return facts, ["source is not a regular file; refusing directories, devices and pipes"]
    facts["source_size"] = status.st_size
    sidecar_problems = _sidecar_problems(source)
    if sidecar_problems:
        return facts, sidecar_problems
    try:
        connection = _open_readonly(source)
    except sqlite3.Error as error:
        return facts, [f"source is not a valid SQLite database ({error})"]
    try:
        with closing(connection):
            return facts, _source_facts(connection, facts)
    except sqlite3.DatabaseError as error:
        return facts, [f"source is not a valid SQLite database ({error})"]


def _destination_problems(destination, source):
    """No overwrite, no alias of the original, parent must exist."""
    destination = os.path.abspath(destination)
    problems = []
    parent = os.path.dirname(destination) or "."
    if not os.path.isdir(parent):
        problems.append(f"destination directory does not exist ({parent}); create it first")
    if os.path.lexists(destination):
        problems.append(f"destination already exists: refusing to overwrite ({destination})")
    if os.path.realpath(destination) == os.path.realpath(os.path.abspath(source)):
        problems.append("destination equals the original source path; the original is never replaced")
    return problems


def _disk_free_bytes(path):
    return shutil.disk_usage(path if path else ".").free


def _reserve_staging_path(destination):
    """Reserve an empty, private staging file atomically (O_EXCL, POSIX 0600).

    tempfile.mkstemp creates the file before any SQLite byte exists; VACUUM
    INTO fills the reserved empty file (a non-empty reservation is refused,
    fail closed). Windows ACLs follow the parent directory (docs).
    """
    parent = os.path.dirname(os.path.abspath(destination)) or "."
    try:
        handle, staging = tempfile.mkstemp(prefix=STAGING_PREFIX, dir=parent)
    except OSError as error:
        raise ReclaimError(
            f"could not reserve a private staging file in the destination directory"
            f" ({error.strerror}); refusing to continue"
        ) from error
    os.close(handle)
    return staging


def _discard(path):
    """Remove the tool's own staging scratch; never touches anything else."""
    try:
        os.unlink(path)
    except OSError as error:
        print(f"warning: staging copy {path} could not be removed ({error.strerror})", file=sys.stderr)


def _harden_permissions(path):
    try:
        os.chmod(path, 0o600)
    except OSError as error:
        if os.name == "posix":
            raise ReclaimError(
                f"could not restrict candidate permissions to 0600 ({error.strerror}); refusing to continue"
            ) from error
        # Windows: os.chmod has no POSIX semantics; the candidate keeps the
        # destination directory's ACLs (doc/sqlite-space-reclaim.md).


def _validate_candidate(candidate, facts):
    """Validate the staged candidate against the source facts (problems, summary)."""
    problems, summary = [], {}
    try:
        with closing(_open_readonly(candidate)) as connection:
            summary["auto_vacuum"] = int(connection.execute("PRAGMA auto_vacuum").fetchone()[0])
            if summary["auto_vacuum"] != 2:
                problems.append(f"candidate auto_vacuum is {summary['auto_vacuum']}, expected 2 (INCREMENTAL)")
            problems.extend(_integrity_problems(connection, "candidate"))
            identity, identity_problems = _read_identity(connection)
            problems.extend(identity_problems)
            summary["schema_version"] = identity.get("schema_version")
            if identity_problems:
                return problems, summary
            if identity["tables"] != (facts.get("identity") or {}).get("tables"):
                problems.append("candidate table set differs from the source; refusing to publish")
                return problems, summary
            candidate_meta = _meta_rows(connection, identity)
            for table, expected in (facts.get("meta_rows") or {}).items():
                if candidate_meta.get(table) != expected:
                    problems.append(
                        f"{table} identity metadata differs between source and candidate; refusing to publish"
                    )
            candidate_nonces = (
                int(connection.execute(f"SELECT COUNT(*) FROM {NONCES_TABLE}").fetchone()[0])
                if NONCES_TABLE in identity["tables"] else 0
            )
            if candidate_nonces != facts.get("nonces_count"):
                problems.append(
                    "replay data (worker_nonces rows) differs from the source; refusing to publish"
                )
    except sqlite3.Error as error:
        problems.append(f"candidate validation failed ({error})")
    return problems, summary


def _print_fact(label, value):
    print(f"{label}: {value if value is not None else 'unknown'}")


def _cmd_preflight(args):
    facts, problems = _validate_source(args.source)
    print(
        "scope: metadata only (identity, pragmas and sidecars; full integrity and"
        f" content checks run during prepare with the offline ack); see {DOCS_PATH}"
    )
    for key in (
        "source", "source_size", "journal_mode", "auto_vacuum", "page_size",
        "page_count", "freelist_count", "schema_version", "auth_schema_major",
    ):
        _print_fact(key, facts.get(key))
    headroom = int((facts.get("source_size") or 0) * RECLAIM_HEADROOM_FACTOR)
    print(f"prepare headroom estimate: {headroom} bytes (factor {RECLAIM_HEADROOM_FACTOR}; see {DOCS_PATH})")
    for problem in problems:
        print(f"problem: {problem}", file=sys.stderr)
    print(
        "preflight: ready" if not problems else "preflight: not ready",
        file=sys.stdout if not problems else sys.stderr,
    )
    return 1 if problems else 0

def _cmd_prepare(args):
    destination_problems = _destination_problems(args.destination, args.source)
    if destination_problems:
        raise ReclaimError("; ".join(destination_problems))
    facts, problems = _validate_source(args.source)
    if problems:
        raise ReclaimError("; ".join(problems))
    needed = int(facts["source_size"] * RECLAIM_HEADROOM_FACTOR)
    dest_parent = os.path.dirname(os.path.abspath(args.destination))
    try:
        free = _disk_free_bytes(dest_parent)
    except OSError as error:
        raise ReclaimError(
            f"could not measure free space on the destination filesystem ({error.strerror});"
            " refusing to continue without proof"
        ) from error
    if free < needed:
        raise ReclaimError(
            f"destination filesystem has only {free} free bytes; the conservative estimate"
            f" asks for {needed} bytes (source size x headroom factor {RECLAIM_HEADROOM_FACTOR});"
            f" plan headroom per {DOCS_PATH}"
        )
    deep_problems = _source_deep_problems(args.source, facts)
    if deep_problems:
        raise ReclaimError("; ".join(deep_problems))
    try:
        source_digest = _sha256_file(args.source)
    except OSError as error:
        raise ReclaimError(f"cannot read the original source file ({error.strerror}); refusing to continue") from error
    staging = _reserve_staging_path(args.destination)
    try:
        # staging file reserved empty and private (0600) before any content
        # byte; VACUUM INTO fills it via a mode=ro source connection (the
        # original stays untouched, rechecked via hash).
        try:
            with closing(_open_readonly(args.source)) as source_connection:
                source_connection.execute("PRAGMA auto_vacuum = INCREMENTAL")
                source_connection.execute("VACUUM INTO ?", (staging,))
            _harden_permissions(staging)
            candidate_problems, summary = _validate_candidate(staging, facts)
            try:
                source_digest_after = _sha256_file(args.source)
            except OSError as error:
                candidate_problems.append(f"the original source file became unreadable ({error.strerror}); refusing to publish")
            else:
                if source_digest_after != source_digest:
                    candidate_problems.append("the original source file changed during preparation; refusing to publish")
            if candidate_problems:
                raise ReclaimError("; ".join(candidate_problems))
        except BaseException:
            _discard(staging)
            raise
        try:
            # Atomic create-only publish: os.link fails when the destination
            # appeared after the preflight; os.replace is never used so an
            # existing destination can never be overwritten.
            os.link(staging, args.destination)
        except OSError as failure:
            raise ReclaimError(
                f"could not atomically publish the validated candidate ({failure}); the"
                f" validated staging copy stays at {staging}; never overwrite an existing"
                f" file with it manually; see {DOCS_PATH}"
            ) from failure
        _discard(staging)
    except sqlite3.Error as error:
        raise ReclaimError(f"SQLite refused the preparation ({error})") from error
    print("prepared compacted candidate (no automatic promotion):")
    _print_fact("source", f"{facts['source']} ({facts['source_size']} bytes)")
    _print_fact("candidate", f"{args.destination} ({os.stat(args.destination).st_size} bytes)")
    _print_fact("candidate_auto_vacuum", f"{summary['auto_vacuum']} (INCREMENTAL)")
    _print_fact("candidate_integrity_check", "ok")
    _print_fact("candidate_schema_version", summary.get("schema_version"))
    _print_fact("source_auto_vacuum_unchanged", facts.get("auto_vacuum"))
    print(f"next_step: manual promotion only, with every Control Plane process still stopped; see {DOCS_PATH}")
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog=PROG,
        description=(
            "Offline maintenance for an existing Control Plane SQLite database: preflight one source"
            " file and, explicitly, prepare a compacted, validated auto_vacuum=INCREMENTAL (mode 2)"
            " candidate copy; the tool never stops services, replaces the original, promotes or deploys."
        ),
        epilog=f"This tool cannot prove that Control Plane processes are stopped; stop every writer and follow {DOCS_PATH}.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    preflight = commands.add_parser(
        "preflight", help="read-only facts-and-problems check of one existing Control Plane SQLite source file"
    )
    preflight.add_argument("--source", required=True, help="existing Control Plane SQLite database file (metadata-only check)")
    preflight.set_defaults(func=_cmd_preflight)
    prepare = commands.add_parser(
        "prepare", help="prepare a compacted, validated INCREMENTAL candidate copy; promotion stays manual"
    )
    prepare.add_argument("--source", required=True, help="existing Control Plane SQLite database file")
    prepare.add_argument("--destination", required=True, help="candidate path; must not exist")
    prepare.add_argument(
        "--offline-confirmed",
        action="store_true",
        required=True,
        help="operator guard; does NOT prove the service is stopped: stop every Control Plane process first",
    )
    prepare.set_defaults(func=_cmd_prepare)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except ReclaimError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    except sqlite3.Error as error:
        print(f"error: SQLite refused the operation ({error})", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
