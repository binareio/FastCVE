#!/usr/bin/env bash
#
# Normalise pydantic v1 `class Config: extra = ...` across the FastCVE model layer.
#
# Two transformations, applied in order:
#
#   1. Canonical enum form. Every `extra = 'allow' | 'ignore' | 'forbid'` string
#      literal becomes `extra = Extra.<member>`, and any model file that ends up
#      referencing `Extra` is guaranteed to import it from pydantic. Rewriting the
#      literal without adding the import is what broke src/common/models/cve_history.py
#      (NameError at class-body execution, i.e. at import — the web app would not
#      boot). The import is now part of the transformation, not an assumption.
#
#   2. forbid -> ignore. These models parse third-party NVD responses, and NVD adds
#      fields without notice (see FastCVE#26 / metrics.ssvcV203). Under `forbid`,
#      upstream schema drift surfaces as an HTTP 500 rather than an ignored key.
#
# Every edit is staged in a temp copy and verified before it is written back, and
# the script exits non-zero if it patched nothing or if any verification failed —
# a silent no-op must not pass for success. Idempotent: a second run reports
# "already canonical" and changes nothing.
#
# Scope note: this is a text transformation. It rewrites `extra = <literal>`
# assignments wherever they appear in a file that imports pydantic, including in
# comments or strings if one ever contained that exact spelling. No such case
# exists in this tree; if the model layer grows one, prefer an AST rewriter
# (see patch_metrics.py) over widening these patterns.
#
# Requires: bash 4+, GNU sed, GNU grep.
#
# Usage: patch.sh [--dry-run] [--help] [TARGET_DIR]
#
set -euo pipefail

# Matches the pydantic import line in its single-line form only; the parenthesised
# multi-line form is detected and refused rather than corrupted.
readonly PYDANTIC_IMPORT_RE='^from pydantic import '
readonly EXTRA_ASSIGN_RE='\bextra[[:space:]]*=[[:space:]]*'
readonly EXTRA_MEMBERS='allow|ignore|forbid'

dry_run=0
workdir=''

usage() {
	cat <<'EOF'
Usage: patch.sh [--dry-run] [--help] [TARGET_DIR]

Normalise `class Config: extra = ...` in the FastCVE pydantic models to the
canonical `Extra.<member>` enum form, ensure `Extra` is imported wherever it is
referenced, and downgrade `forbid` to `ignore`.

  --dry-run    Report what would change; write nothing.
  -h, --help   This text.
  TARGET_DIR   Directory to scan. Defaults to <repo>/src/common/models, resolved
               from this script's own location rather than from $PWD.

Exit status:
  0  patched, or every file already canonical (also for --dry-run)
  1  no candidate files found, or an edit failed to verify
EOF
}

die() {
	printf 'ERROR: %s\n' "$*" >&2
	exit 1
}

cleanup() {
	if [[ -n $workdir && -d $workdir ]]; then
		rm -rf -- "$workdir"
	fi
}

# Model files worth touching: a .py that both assigns `extra` and imports pydantic.
# Requiring the import keeps the loose `extra =` selector from reaching unrelated
# modules that happen to use the same variable name.
select_model_files() {
	local dir=$1 file
	while IFS= read -r file; do
		if grep -qE "$PYDANTIC_IMPORT_RE" -- "$file"; then
			printf '%s\n' "$file"
		fi
	done < <(grep -rlE --include='*.py' "$EXTRA_ASSIGN_RE" -- "$dir" | sort)
}

# `extra = 'allow'` -> `extra = Extra.allow`, for each member, whatever the quoting
# and spacing. Leading indentation is outside the match and is preserved.
normalize_extra_to_enum() {
	local file=$1
	sed -Ei "s/${EXTRA_ASSIGN_RE}['\"](${EXTRA_MEMBERS})['\"]/extra = Extra.\1/g" -- "$file"
}

# `extra = Extra.forbid` -> `extra = Extra.ignore`. The `.` is escaped; unescaped it
# is a wildcard that would also match e.g. `ExtraXforbid`.
downgrade_forbid_to_ignore() {
	local file=$1
	sed -Ei "s/${EXTRA_ASSIGN_RE}Extra\.forbid\b/extra = Extra.ignore/g" -- "$file"
}

# Guarantee the postcondition the old script only assumed: if a file references
# `Extra`, it imports `Extra`. Prints a reason and returns 1 for import shapes it
# cannot safely edit, rather than guessing.
ensure_extra_import() {
	local file=$1 label=$2 lineno import_line

	if ! grep -qE '\bExtra\.' -- "$file"; then
		return 0 # nothing references Extra; no import needed
	fi
	if grep -qE "${PYDANTIC_IMPORT_RE}[^(]*\bExtra\b" -- "$file"; then
		return 0 # already imported
	fi

	lineno=$(grep -nE "$PYDANTIC_IMPORT_RE" -- "$file" | head -n 1 | cut -d: -f1)
	if [[ -z $lineno ]]; then
		printf "%s: references Extra but has no 'from pydantic import' line\n" "$label" >&2
		return 1
	fi

	import_line=$(sed -n "${lineno}p" -- "$file")
	if [[ $import_line == *'('* ]]; then
		printf '%s:%s: multi-line pydantic import; add Extra by hand\n' "$label" "$lineno" >&2
		return 1
	fi

	# Insert after BaseModel to match the existing style in cve.py / cpe.py
	# (`from pydantic import BaseModel, Extra, Field, ...`); otherwise append.
	if [[ $import_line == *BaseModel* ]]; then
		sed -Ei "${lineno}s/\bBaseModel\b/BaseModel, Extra/" -- "$file"
	else
		sed -Ei "${lineno}s/$/, Extra/" -- "$file"
	fi
}

# The invariants every patched file must satisfy. This is the check whose absence
# let the original script ship a module that could not be imported.
verify_file() {
	local file=$1 label=$2 rc=0

	if grep -qE "${EXTRA_ASSIGN_RE}['\"]" -- "$file"; then
		printf '%s: still assigns extra a string literal\n' "$label" >&2
		rc=1
	fi
	if grep -qE "${EXTRA_ASSIGN_RE}Extra\.forbid\b" -- "$file"; then
		printf '%s: still assigns extra = Extra.forbid\n' "$label" >&2
		rc=1
	fi
	if grep -qE '\bExtra\.' -- "$file" && ! grep -qE "${PYDANTIC_IMPORT_RE}[^(]*\bExtra\b" -- "$file"; then
		printf '%s: references Extra without importing it\n' "$label" >&2
		rc=1
	fi
	# Defence in depth against a malformed edit. Skipped if python3 is unavailable;
	# the grep invariants above are the load-bearing checks.
	if command -v python3 >/dev/null 2>&1; then
		if ! python3 -c 'import ast,sys; ast.parse(open(sys.argv[1]).read())' "$file" 2>/dev/null; then
			printf '%s: no longer parses as Python\n' "$label" >&2
			rc=1
		fi
	fi

	return "$rc"
}

# Stage every edit in a temp copy, verify, then write back. Returns:
#   0 patched (or would patch, under --dry-run)   1 failed   2 already canonical
patch_file() {
	local file=$1 work
	work="${workdir}/$(basename -- "$file")"
	cp -- "$file" "$work"

	normalize_extra_to_enum "$work"
	downgrade_forbid_to_ignore "$work"
	ensure_extra_import "$work" "$file" || return 1

	if cmp -s -- "$file" "$work"; then
		return 2
	fi
	verify_file "$work" "$file" || return 1

	# Copy contents rather than mv, to keep the original inode and permissions.
	if ((dry_run == 0)); then
		cat -- "$work" >"$file"
	fi
	return 0
}

main() {
	local script_dir target_dir file rc
	local -a files=()
	local patched=0 already=0 failed=0

	script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
	target_dir="${script_dir}/src/common/models"

	while (($#)); do
		case $1 in
		--dry-run) dry_run=1 ;;
		-h | --help)
			usage
			exit 0
			;;
		-*)
			printf 'ERROR: unknown option: %s\n\n' "$1" >&2
			usage >&2
			exit 1
			;;
		*) target_dir=$1 ;;
		esac
		shift
	done

	[[ -d $target_dir ]] || die "not a directory: ${target_dir}"

	workdir=$(mktemp -d)
	trap cleanup EXIT

	mapfile -t files < <(select_model_files "$target_dir")
	((${#files[@]} > 0)) || die "no pydantic model files assigning \`extra\` under ${target_dir}
       The model layout may have moved. Locate it with:
         grep -rn 'extra =' --include='*.py' ${target_dir}"

	for file in "${files[@]}"; do
		rc=0
		patch_file "$file" || rc=$?
		case $rc in
		0)
			if ((dry_run)); then
				printf 'would patch: %s\n' "$file"
			else
				printf 'patched: %s\n' "$file"
			fi
			((++patched))
			;;
		2)
			printf 'already canonical: %s\n' "$file"
			((++already))
			;;
		*)
			printf 'FAILED: %s\n' "$file" >&2
			((++failed))
			;;
		esac
	done

	((failed == 0)) || die "${failed} file(s) could not be patched safely; no partial writes were made"

	if ((patched == 0)); then
		printf 'OK: nothing to do; %d file(s) already canonical\n' "$already"
		return 0
	fi

	local verb='normalised'
	if ((dry_run)); then
		verb='would normalise'
	fi
	printf 'OK: %s %d file(s) (%d already canonical)\n' "$verb" "$patched" "$already"
}

main "$@"
