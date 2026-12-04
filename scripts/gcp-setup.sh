#!/usr/bin/env bash
# pq-inventory: create the read-only reader for Google Cloud.
#
#   bash gcp-setup.sh SCOPE [READER_PROJECT]
#
#   SCOPE           projects/PROJECT_ID, folders/NUMBER or organizations/NUMBER
#   READER_PROJECT  project that holds the reader service account and whose
#                   Cloud Asset API quota is used. Defaults to the project in
#                   SCOPE; required for a folder or organization.
#
# What it does:
#   1. enables the Cloud Asset and IAM Credentials APIs in READER_PROJECT
#   2. creates the service account pq-inventory-reader there
#   3. grants it read-only roles at SCOPE (one grant covers every project below)
#   4. lets YOU mint one-hour tokens for it (Token Creator on the reader only)
#   5. prints the commands that undo all of it
#
# It creates no keys and grants no role that can change or read your data.
# Options (environment): MEMBER=user:you@example.com (who may use the reader;
# MEMBER=none when the reader is attached to a VM or Cloud Run service),
# DETAIL_ROLES="" to skip the two optional roles, SKIP_CHECK=1 to skip the
# permission check that runs before anything is changed.
set -euo pipefail

SCOPE="${1:?usage: gcp-setup.sh projects/PROJECT_ID|folders/NUMBER|organizations/NUMBER [READER_PROJECT]}"
case "$SCOPE" in
  projects/*)      KIND=projects;                ID="${SCOPE#projects/}" ;;
  folders/*)       KIND="resource-manager folders"; ID="${SCOPE#folders/}" ;;
  organizations/*) KIND=organizations;           ID="${SCOPE#organizations/}" ;;
  *) echo "scope must start with projects/, folders/ or organizations/" >&2; exit 2 ;;
esac
READER_PROJECT="${2:-}"
if [ -z "$READER_PROJECT" ]; then
  [ "$KIND" = projects ] || { echo "give READER_PROJECT for a folder or organization scope" >&2; exit 2; }
  READER_PROJECT="$ID"
fi
SA="pq-inventory-reader@${READER_PROJECT}.iam.gserviceaccount.com"
MEMBER="${MEMBER:-user:$(gcloud config get-value account 2>/dev/null)}"

# Read-only roles at the scope.
#   cloudasset.viewer            list resource metadata through Cloud Asset Inventory (all the scan needs)
# Optional, used only when Cloud Asset Inventory leaves out a certificate's public PEM:
#   compute.viewer               read that load balancer certificate
#   certificatemanager.viewer    read that Certificate Manager certificate
SCOPE_ROLES=(roles/cloudasset.viewer ${DETAIL_ROLES-roles/compute.viewer roles/certificatemanager.viewer})
# On the reader's project: every Cloud Asset Inventory call needs serviceusage.services.use there.
QUOTA_ROLE=roles/serviceusage.serviceUsageConsumer

echo "== scope $SCOPE, reader $SA"

# Check every permission the steps below need before changing anything, so a
# missing role stops the script here instead of leaving the setup half done.
MISSING=""
# lacking RESOURCE PERMISSION...: add the permissions the caller lacks on
# RESOURCE to MISSING; fail if Google cannot be asked. The token goes to
# curl on stdin, not on its command line, where other users could see it.
lacking() {
  local res="$1" body="" granted p
  shift
  for p in "$@"; do body="$body\"$p\","; done
  granted=$(printf 'Authorization: Bearer %s\n' "$TOKEN" |
    curl -fsS -X POST "https://cloudresourcemanager.googleapis.com/v3/${res}:testIamPermissions" \
      -H @- -H "Content-Type: application/json" -d "{\"permissions\":[${body%,}]}") || return 1
  for p in "$@"; do
    case "$granted" in *"\"$p\""*) ;; *) MISSING="$MISSING
   $p on $res" ;; esac
  done
}

if [ "${SKIP_CHECK:-}" != 1 ]; then
  echo "== 0. check your permissions"
  case "$KIND" in
    projects)      SCOPE_SET=resourcemanager.projects.setIamPolicy ;;
    organizations) SCOPE_SET=resourcemanager.organizations.setIamPolicy ;;
    *)             SCOPE_SET=resourcemanager.folders.setIamPolicy ;;
  esac
  READER_NEEDS=serviceusage.services.enable
  [ "$SCOPE" = "projects/$READER_PROJECT" ] || READER_NEEDS="$READER_NEEDS resourcemanager.projects.setIamPolicy"
  gcloud iam service-accounts describe "$SA" --project "$READER_PROJECT" >/dev/null 2>&1 ||
    READER_NEEDS="$READER_NEEDS iam.serviceAccounts.create"
  [ "$MEMBER" = none ] || READER_NEEDS="$READER_NEEDS iam.serviceAccounts.setIamPolicy"

  CHECKED=yes
  TOKEN=$(gcloud auth print-access-token 2>/dev/null) || CHECKED=no
  if [ "$CHECKED" = yes ]; then
    lacking "$SCOPE" "$SCOPE_SET" || CHECKED=no
    # shellcheck disable=SC2086  # a list of permissions
    lacking "projects/$READER_PROJECT" $READER_NEEDS || CHECKED=no
  fi
  if [ -n "$MISSING" ]; then
    echo "Nothing was changed. $(gcloud config get-value account 2>/dev/null) lacks:$MISSING" >&2
    echo "Ask an owner of $SCOPE to run this script, or to grant you those permissions." >&2
    exit 1
  fi
  if [ "$CHECKED" = yes ]; then
    echo "   ok"
  else
    echo "   could not check them all; continuing (SKIP_CHECK=1 skips this step)" >&2
  fi
fi

echo "== 1. enable APIs in $READER_PROJECT"
gcloud services enable cloudasset.googleapis.com iamcredentials.googleapis.com --project "$READER_PROJECT" --quiet

echo "== 2. create the reader service account (no key)"
gcloud iam service-accounts describe "$SA" --project "$READER_PROJECT" >/dev/null 2>&1 ||
  gcloud iam service-accounts create pq-inventory-reader --project "$READER_PROJECT" \
    --display-name "pq-inventory read-only" --description "Read-only inventory of public-key cryptography" --quiet

# A new service account takes a few seconds to become visible to IAM;
# retry a binding while Google reports it does not exist yet.
retry() {
  local i
  for i in 1 2 3 4 5 6; do
    "$@" && return 0
    echo "   (waiting for the new service account to propagate)" >&2
    sleep $((i * 5))
  done
  "$@"
}

echo "== 3. grant read-only roles"
for role in "${SCOPE_ROLES[@]}"; do
  # shellcheck disable=SC2086  # KIND is two words for folders
  retry gcloud $KIND add-iam-policy-binding "$ID" --member "serviceAccount:$SA" --role "$role" --condition=None --quiet >/dev/null
  echo "   $role on $SCOPE"
done
retry gcloud projects add-iam-policy-binding "$READER_PROJECT" --member "serviceAccount:$SA" --role "$QUOTA_ROLE" --condition=None --quiet >/dev/null
echo "   $QUOTA_ROLE on projects/$READER_PROJECT"

if [ "$MEMBER" != none ]; then
  echo "== 4. let $MEMBER mint tokens for the reader"
  retry gcloud iam service-accounts add-iam-policy-binding "$SA" --project "$READER_PROJECT" \
    --member "$MEMBER" --role roles/iam.serviceAccountTokenCreator --quiet >/dev/null
fi

cat <<UNDO

== Done. In pq-inventory, connect Google Cloud with:
   scope:  $SCOPE
   reader: $SA
New grants can take a minute or two to apply.

== To undo everything:
$(for role in "${SCOPE_ROLES[@]}"; do echo "gcloud $KIND remove-iam-policy-binding $ID --member serviceAccount:$SA --role $role --condition=None"; done)
gcloud projects remove-iam-policy-binding $READER_PROJECT --member serviceAccount:$SA --role $QUOTA_ROLE --condition=None
gcloud iam service-accounts delete $SA --project $READER_PROJECT
# and, if nothing else uses them:
gcloud services disable cloudasset.googleapis.com --project $READER_PROJECT
UNDO
