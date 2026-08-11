#!/usr/bin/env bash
# Production deploy helper for CPA-FORK, installed as
# /usr/local/sbin/cpa-fork-deploy (root-owned, mode 0755).
#
# Consumes a gzipped `docker save` stream on stdin, validates that the
# loaded image is exactly the expected tag, atomically updates
# CPA_IMAGE in /opt/cpa-fork/.env, brings the existing compose stack up,
# health-checks http://127.0.0.1:18317/healthz with a bounded timeout,
# and rolls back to the previous env/image on any failure.
# Never deletes images, volumes, or data.
set -euo pipefail

readonly DEPLOY_DIR="/opt/cpa-fork"
readonly ENV_FILE="${DEPLOY_DIR}/.env"
readonly COMPOSE_FILE="${DEPLOY_DIR}/compose.yaml"
readonly HEALTH_URL="http://127.0.0.1:18317/healthz"
readonly HEALTH_TIMEOUT_SEC="${CPA_FORK_HEALTH_TIMEOUT_SEC:-120}"
readonly TAG_RE='^cpa-fork:git-[0-9a-f]{40}$'
log() { printf '[cpa-fork-deploy] %s\n' "$*" >&2; }

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
	log "refusing non-root execution; invoke through the restricted sudo rule"
	exit 77
fi
exec 9>/run/lock/cpa-fork-deploy.lock
flock -n 9 || {
	log "another production deployment is already running"
	exit 75
}

if [ "$#" -ne 1 ]; then
	log "usage: cpa-fork-deploy <image-tag>; expects gzipped 'docker save' on stdin"
	exit 64
fi
image_tag="$1"
compose_container_ids=""
loaded_image_id=""

if [[ ! "$image_tag" =~ $TAG_RE ]]; then
	log "refusing tag '${image_tag}'; expected ${TAG_RE}"
	exit 65
fi

if [ ! -f "$COMPOSE_FILE" ]; then
	log "compose file not found: ${COMPOSE_FILE}"
	exit 66
fi

# Snapshot previous state for rollback. prev_env is a temp copy of the
# whole env file; prev_tag is the CPA_IMAGE it defined, if any.
prev_env=""
prev_tag=""
if [ -f "$ENV_FILE" ]; then
	prev_env="$(mktemp "${ENV_FILE}.prev.XXXXXX")"
	cp "$ENV_FILE" "$prev_env"
	prev_tag="$(awk -F= '/^CPA_IMAGE=/{print $2}' "$ENV_FILE" | tail -n 1)"
fi
tmp_env=""
cleanup() {
	[ -z "$prev_env" ] || rm -f "$prev_env"
	[ -z "$tmp_env" ] || rm -f "$tmp_env"
}
trap cleanup EXIT


rollback() {
	log "deploy failed; restoring previous environment"
	if [ -z "$prev_tag" ]; then
		log "no previous image to restore; stopping the failed service"
		if ! docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" stop; then
			for container_id in $compose_container_ids; do
				docker stop "$container_id" >/dev/null 2>&1 || true
			done
		fi
		if [ -n "$prev_env" ]; then
			mv -f "$prev_env" "$ENV_FILE"
			prev_env=""
		else
			rm -f "$ENV_FILE"
		fi
		return
	fi
	if [ -z "$prev_env" ]; then
		log "previous environment snapshot is missing; manual intervention required"
		return
	fi
	mv -f "$prev_env" "$ENV_FILE"
	prev_env=""
	log "restarting with previous image ${prev_tag}"
	if ! docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" up -d --pull never; then
		log "rollback compose up failed; manual intervention required"
		return
	fi
	local deadline=$(($(date +%s) + HEALTH_TIMEOUT_SEC))
	while [ "$(date +%s)" -lt "$deadline" ]; do
		if curl --max-time 5 -fsS -o /dev/null "$HEALTH_URL"; then
			log "previous image healthy after rollback"
			return
		fi
		sleep 2
	done
	log "previous image did not become healthy within ${HEALTH_TIMEOUT_SEC}s"
}

load_and_verify() {
	log "loading image ${image_tag} from stdin"
	if ! gunzip -c | docker load; then
		log "failed to load image stream"
		return 1
	fi
	if ! loaded_image_id="$(docker image inspect --format '{{.Id}}' "$image_tag")"; then
		log "unable to inspect loaded image ${image_tag}"
		return 1
	fi
	log "image ${image_tag} loaded and verified"
}

verify_running_image() {
	local container_id running_image_id
	if ! compose_container_ids="$(docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" ps -q)"; then
		log "unable to list Compose containers"
		return 1
	fi
	for container_id in $compose_container_ids; do
		running_image_id="$(docker inspect --format '{{.Image}}' "$container_id" 2>/dev/null || true)"
		if [ "$running_image_id" = "$loaded_image_id" ]; then
			log "running container uses loaded image ${loaded_image_id}"
			return 0
		fi
	done
	log "running Compose container does not use loaded image ${loaded_image_id}"
	return 1
}

set_env() {
	local tag="$1"
	tmp_env="$(mktemp "${ENV_FILE}.XXXXXX")"
	if [ -f "$ENV_FILE" ]; then
		awk '!/^CPA_IMAGE=/{print}' "$ENV_FILE" >"$tmp_env"
	fi
	printf 'CPA_IMAGE=%s\n' "$tag" >>"$tmp_env"
	chmod 600 "$tmp_env"
	mv -f "$tmp_env" "$ENV_FILE"
	tmp_env=""
	log "CPA_IMAGE set to ${tag}"
}

wait_healthy() {
	local deadline=$(($(date +%s) + HEALTH_TIMEOUT_SEC))
	while [ "$(date +%s)" -lt "$deadline" ]; do
		if curl --max-time 5 -fsS -o /dev/null "$HEALTH_URL"; then
			log "health check passed at ${HEALTH_URL}"
			return 0
		fi
		sleep 2
	done
	log "health check did not pass within ${HEALTH_TIMEOUT_SEC}s"
	return 1
}

load_and_verify || exit 1

set_env "$image_tag"

if ! docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" up -d --pull never; then
	log "compose up failed"
	rollback
	exit 1
fi

if ! verify_running_image; then
	rollback
	exit 1
fi

if ! wait_healthy; then
	rollback
	exit 1
fi

[ -z "$prev_env" ] || rm -f "$prev_env"
prev_env=""
log "deploy complete: ${image_tag}"
