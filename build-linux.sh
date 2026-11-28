#!/bin/sh
set -eu

if [ "$#" -gt 1 ]; then
    printf 'Usage: %s [output-directory]\n' "$0" >&2
    exit 2
fi

agent_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
output_dir=${1:-"$agent_dir/target/linux"}
mkdir -p -- "$output_dir"
output_dir=$(CDPATH= cd -- "$output_dir" && pwd)
if [ -d "$output_dir/nodeye-agent" ]; then
    printf 'Output path is a directory: %s\n' "$output_dir/nodeye-agent" >&2
    exit 1
fi
work_dir=$(mktemp -d "$output_dir/.nodeye-agent.XXXXXX")
container=

cleanup() {
    if [ -n "$container" ]; then
        docker rm "$container" >/dev/null || :
    fi
    rm -rf -- "$work_dir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

docker build --target build --iidfile "$work_dir/image-id" "$agent_dir"
container=$(docker create --pull never "$(cat "$work_dir/image-id")")
docker cp "$container:/build/target/release/nodeye-agent" "$work_dir/nodeye-agent"
mv -f -- "$work_dir/nodeye-agent" "$output_dir/"
printf 'Built %s\n' "$output_dir/nodeye-agent"
