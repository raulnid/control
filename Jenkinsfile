// Throwaway Kaniko + GitOps pod in the `jenkins` namespace.
// 1. Builds and pushes private image to GitHub Container Registry (ghcr.io/raulnid/control).
// 2. Updates `apps/production/control/deployment.yaml` in `raulnid/homelab` with the immutable
//    `<short-sha>@<digest>` image reference so Flux automatically rolls out the new version.
// Requires:
//   - k8s Secret `ghcr-push` in namespace `jenkins` (synced from OpenBao `infra/jenkins/github`)
//   - Jenkins credential `github-pat` (synced from OpenBao `infra/jenkins/github`)
pipeline {
  agent {
    kubernetes {
      yaml '''
apiVersion: v1
kind: Pod
spec:
  containers:
    - name: kaniko
      image: gcr.io/kaniko-project/executor:debug
      command:
        - /busybox/cat
      tty: true
      resources:
        requests:
          cpu: 500m
          memory: 1536Mi
        limits:
          memory: 4Gi
      volumeMounts:
        - name: ghcr-push
          mountPath: /kaniko/.docker
          readOnly: true
    - name: git
      image: alpine/git:2.47.2
      command:
        - cat
      tty: true
      resources:
        requests:
          cpu: 20m
          memory: 32Mi
        limits:
          memory: 128Mi
  volumes:
    - name: ghcr-push
      secret:
        secretName: ghcr-push
        items:
          - key: .dockerconfigjson
            path: config.json
'''
    }
  }

  options {
    disableConcurrentBuilds()
    buildDiscarder(logRotator(numToKeepStr: '10'))
    timeout(time: 30, unit: 'MINUTES')
  }

  environment {
    IMAGE_REPO   = 'ghcr.io/raulnid/control'
    HOMELAB_REPO = 'https://github.com/raulnid/homelab.git'
  }

  stages {
    stage('Build & Push to GHCR') {
      steps {
        container(name: 'kaniko', shell: '/busybox/sh') {
          sh '''
            set -eu
            SHORT_SHA="$(echo "${GIT_COMMIT}" | cut -c1-8)"
            RAW_BRANCH="${BRANCH_NAME:-${GIT_BRANCH:-}}"
            IS_MAIN="0"
            if [ "${RAW_BRANCH}" = "main" ] || [ "${RAW_BRANCH}" = "origin/main" ] || [ "${RAW_BRANCH}" = "refs/heads/main" ]; then
              IS_MAIN="1"
            fi

            if [ "${IS_MAIN}" = "1" ]; then
              echo "Building main branch: ${IMAGE_REPO}:${SHORT_SHA} and ${IMAGE_REPO}:latest"
              /kaniko/executor \
                --context="dir://${WORKSPACE}" \
                --dockerfile="${WORKSPACE}/deploy/Dockerfile" \
                --destination="${IMAGE_REPO}:${SHORT_SHA}" \
                --destination="${IMAGE_REPO}:latest" \
                --digest-file="${WORKSPACE}/.image-digest" \
                --cache=true \
                --cache-repo="${IMAGE_REPO}/cache" \
                --snapshot-mode=redo \
                --compressed-caching=false \
                --use-new-run \
                --label="org.opencontainers.image.source=https://github.com/raulnid/control" \
                --label="org.opencontainers.image.revision=${GIT_COMMIT}"
            else
              echo "Building non-main branch (${RAW_BRANCH:-unknown}): pushing ${IMAGE_REPO}:${SHORT_SHA} ONLY (no :latest, no GitOps)"
              /kaniko/executor \
                --context="dir://${WORKSPACE}" \
                --dockerfile="${WORKSPACE}/deploy/Dockerfile" \
                --destination="${IMAGE_REPO}:${SHORT_SHA}" \
                --digest-file="${WORKSPACE}/.image-digest" \
                --cache=true \
                --cache-repo="${IMAGE_REPO}/cache" \
                --snapshot-mode=redo \
                --compressed-caching=false \
                --use-new-run \
                --label="org.opencontainers.image.source=https://github.com/raulnid/control" \
                --label="org.opencontainers.image.revision=${GIT_COMMIT}"
            fi
          '''
        }
      }
    }

    stage('Update Homelab GitOps') {
      when {
        anyOf {
          branch 'main'
          expression {
            def b = env.BRANCH_NAME ?: env.GIT_BRANCH ?: ''
            return b == 'main' || b == 'origin/main' || b == 'refs/heads/main'
          }
        }
      }
      steps {
        withCredentials([
          usernamePassword(
            credentialsId: 'github-pat',
            usernameVariable: 'GH_USER',
            passwordVariable: 'GH_TOKEN'
          )
        ]) {
          container(name: 'git', shell: '/bin/sh') {
            sh '''
              set -eu
              RAW_BRANCH="${BRANCH_NAME:-${GIT_BRANCH:-}}"
              case "${RAW_BRANCH}" in
                main|origin/main|refs/heads/main) ;;
                *)
                  echo "Refusing GitOps deploy from non-main branch: ${RAW_BRANCH:-unknown}"
                  exit 1
                  ;;
              esac

              SHORT_SHA="$(echo "${GIT_COMMIT}" | cut -c1-8)"
              DIGEST="$(xargs < "${WORKSPACE}/.image-digest")"
              NEW_IMAGE="${IMAGE_REPO}:${SHORT_SHA}@${DIGEST}"
              echo "Pinning homelab deployment to ${NEW_IMAGE}"

              ASKPASS="$(mktemp)"
              cat > "${ASKPASS}" <<'EOF'
#!/bin/sh
case "$1" in
  *Username*) echo "${GH_USER}" ;;
  *)          echo "${GH_TOKEN}" ;;
esac
EOF
              chmod 700 "${ASKPASS}"
              trap 'rm -rf "${ASKPASS}" /tmp/homelab' EXIT

              export GIT_ASKPASS="${ASKPASS}"
              export GIT_TERMINAL_PROMPT=0

              git clone --depth=1 --branch=main "${HOMELAB_REPO}" /tmp/homelab
              cd /tmp/homelab

              MANIFEST="apps/production/control/deployment.yaml"
              sed -i -E "s|(image:[[:space:]]*)${IMAGE_REPO}[^[:space:]]*|\\1${NEW_IMAGE}|g" "${MANIFEST}"

              if git diff --quiet "${MANIFEST}"; then
                echo "Homelab manifest already at ${NEW_IMAGE}; skipping push."
                exit 0
              fi

              git config user.name "jenkins-bot"
              git config user.email "110984932+raulnid@users.noreply.github.com"
              git add "${MANIFEST}"
              git commit -m "chore(control): bump image to ${SHORT_SHA}"
              git push origin main
            '''
          }
        }
      }
    }
  }
}
