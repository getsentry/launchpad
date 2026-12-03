#!/bin/bash

eval $(regions-project-env-vars --region="${SENTRY_REGION}")

# Run the distroless image variant in s4s2 first to validate it before other
# regions. The "-distroless" tag is published by cloudbuild.yaml.
IMAGE_TAG="${GO_REVISION_LAUNCHPAD_REPO}"
if [ "${SENTRY_REGION}" = "s4s2" ]; then
  IMAGE_TAG="${GO_REVISION_LAUNCHPAD_REPO}-distroless"
fi

/devinfra/scripts/get-cluster-credentials \
&& k8s-deploy \
  --label-selector="${LABEL_SELECTOR}" \
  --image="us-docker.pkg.dev/sentryio/launchpad-mr/image:${IMAGE_TAG}" \
  --container-name="launchpad"
