#!/usr/bin/env bats
# make tools-pull (mk/tools.mk): pulls every pinned tool image of versions/tools.yaml, with a stubbed docker.

setup() {
  ROOT=$(cd "$BATS_TEST_DIRNAME/../.." && pwd)
  export DOCKER_LOG=$BATS_TEST_TMPDIR/docker.log STUB=$BATS_TEST_TMPDIR/docker RETRY_SLEEP=0
  : > "$DOCKER_LOG"
  # a pull fails when the image contains $FAIL_ON, like an image without a manifest for this platform
  cat > "$STUB" <<'S'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$DOCKER_LOG"
if [[ -n ${FAIL_ON:-} && "$*" == *"$FAIL_ON"* ]]; then
  echo "no matching manifest for linux/arm64/v8 in the manifest list entries" >&2
  exit 1
fi
exit 0
S
  chmod +x "$STUB"
}

pull() { run make -C "$ROOT" --no-print-directory tools-pull DOCKER="$STUB" OUT="$BATS_TEST_TMPDIR/out"; }

@test "tools-pull: pulls every pinned tool image" {
  pull
  [ "$status" -eq 0 ]
  n=$(grep -cE '^[a-z0-9_-]+:[[:space:]]' "$ROOT/versions/tools.yaml")
  [ "$(grep -c '^pull ' "$DOCKER_LOG")" -eq "$n" ]
  grep -q '^pull cgr.dev/chainguard/melange@sha256:' "$DOCKER_LOG"
  grep -q '^pull registry.salsa.debian.org/reproducible-builds/diffoscope@sha256:' "$DOCKER_LOG"
}

@test "tools-pull: diffoscope (only for the report of a repro difference) may be missing, e.g. no arm64 image" {
  FAIL_ON=reproducible-builds/diffoscope pull
  [ "$status" -eq 0 ]
  [[ $output == *"diffoscope is not available here"* ]]
  # the tools after it are still pulled
  grep -q '^pull koalaman/shellcheck@sha256:' "$DOCKER_LOG"
}

@test "tools-pull: any other tool that cannot be pulled fails" {
  FAIL_ON=chainguard/apko pull
  [ "$status" -ne 0 ]
}
