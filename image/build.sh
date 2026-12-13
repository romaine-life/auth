#!/bin/sh
# romaine-auth's Linux build for its image (Dockerfile, ORD-1174), made as auth's c-test-linux job
# makes it, so every step's key is one that job has already put in the house store:
# - the components its uses file names, and theirs, transitively, at the versions the world's list
#   gives them (pipeline-templates suites/c/uses.mjs), each pulled alone into a folder;
# - `ammon . --name ix/auth --outside <the world's outside.pin> --with <use>=<folder>...`, the
#   job's command exactly, its tests included: with --no-tests the house checks' step for auth
#   names no test files, so its arguments are ones the house never built, and Ammon's cold guard
#   refuses it. The tests' objects and runs are the job's, found in the store, so they cost
#   lookups, not compiles. The program is the job's [debug] build, never sanitized.
# A component named in a uses file and missing from the list stops the build.
#
# The source of truth is pipeline-templates suites/c/uses.mjs (resolveUses, placeUses) and test.mjs,
# which this copies: when they change how a job resolves, pulls or builds, this changes with them,
# or the image's keys stop being the job's and Ammon's guard refuses the build. ORD-1184 asks for a
# release to publish its batch's own build, which would end this copy.
#
# Usage: build.sh <the world's release/components> <its release/outside.pin> <folder for the uses>
#                 [argument for the build]...
# Run in auth's source folder; Ammon's home and the store are set up before it.
set -eu
list=$1
outside=$2
into=$3
shift 3
# What's left, in "$@", goes to the build (a run outside the image names its store with --store).

# The world components a uses file names: lines with an owner, past the comments. A name with no
# owner is an outside library, which --outside gives.
uses_of() {
    awk '!/^[[:space:]]*#/ && NF && index($1, "/") {print $1}' "$1"
}

# A round a level of the uses: the list so far, pulled whole each time, since `ammon pull --into`
# makes the folder hold exactly the list it is given.
mkdir -p "$into"
wanted=$into.list
: > "$wanted"
seen=" "
todo=$(uses_of uses)
while [ -n "$todo" ]; do
    added=
    for c in $todo; do
        case $seen in *" $c "*) continue ;; esac
        seen="$seen$c "
        line=$(awk -v c="$c" '$1 == c' "$list")
        if [ -z "$line" ]; then
            echo "build.sh: $c, which a uses file names, isn't on the world's list" >&2
            exit 1
        fi
        printf '%s\n' "$line" >> "$wanted"
        added="$added $c"
    done
    [ -n "$added" ] || break
    ammon pull "$wanted" --into "$into"
    todo=
    for c in $added; do
        if [ -f "$into/$c/uses" ]; then
            todo="$todo $(uses_of "$into/$c/uses")"
        fi
    done
done

for c in $seen; do
    set -- "$@" --with "$c=$into/$c"
done
ammon . --name ix/auth --outside "$outside" "$@"
