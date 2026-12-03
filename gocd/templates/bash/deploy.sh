#!/bin/bash

eval $(regions-project-env-vars --region="${SENTRY_REGION}")

# Regions moved to the distroless image variant, one at a time. The "-distroless"
# tag is published by cloudbuild.yaml.
IMAGE_TAG="${GO_REVISION_LAUNCHPAD_REPO}"
case "${SENTRY_REGION}" in
  s4s2 | de)
    IMAGE_TAG="${GO_REVISION_LAUNCHPAD_REPO}-distroless"
    ;;
esac

/devinfra/scripts/get-cluster-credentials \
&& k8s-deploy \
  --label-selector="${LABEL_SELECTOR}" \
  --image="us-docker.pkg.dev/sentryio/launchpad-mr/image:${IMAGE_TAG}" \
  --container-name="launchpad"
